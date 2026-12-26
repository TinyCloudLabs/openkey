// Owners with a voiceprint, on the tracked migrations in PGlite, for the TC-4655 suites: enrolled now, or before
// voiceprints had their own key, and each way a voiceprint is deleted. The ledger and services are the real ones; the
// node is the caller's (in memory in CI, a real one in the opt-in suite).
import { PGlite } from '@electric-sql/pglite';
import { createPrismaClient, type PrismaClient } from '@openkey/db';
import { createTeeClient, seal } from '@openkey/tee';
import { Wallet } from 'ethers';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  createNodeBiometricPurge,
  purgeBiometricsForAccountDeletion,
  runBiometricRetentionSweepOnce,
} from '../services/biometric-retention-sweeper';
import { appendBiometricEvent, biometricAuditLog, recordRelease, type BiometricConsentRecordRow } from '../services/biometrics-consent';
import { storeTemplateUnderRelease, type BiometricsSpaceWriter, type OwnerKey } from '../services/biometrics-consent-link';
import {
  biometricsOverview,
  deleteVoiceprint,
  ledgerBiometricNodeRevoker,
  nodeBiometricTemplatePurger,
  withdrawBiometricConsent,
} from '../services/biometrics-management';
import { createBiometricsMatchService, MatchError } from '../services/biometrics-match';
import type { BiometricsTemplateStore } from '../services/biometrics-space-writer';
import { nodeTemplateEraser } from '../services/biometrics-template-erasure';
import { createSealingContext, deriveKeyForRecord } from '../services/key-sealing';

const root = resolve(import.meta.dir, '../../../..');
const context = { surface: 'web', requestOrigin: null };
const DAY_MS = 86_400_000;
const tee = createTeeClient();

export async function openLedgerDatabase(): Promise<{ prisma: PrismaClient; close(): Promise<void> }> {
  const directory = await mkdtemp(join(tmpdir(), 'openkey-voiceprint-key-'));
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
  const prisma = createPrismaClient({ connectionString: `pglite:${directory}` });
  return {
    prisma,
    async close() {
      await prisma.$disconnect();
      await rm(directory, { recursive: true, force: true });
    },
  };
}

/** A dense embedding; owners differ by `seed`. */
export function embedding(seed: number): string {
  return Buffer.from(new Float32Array(64).map((_, i) => Math.sin(i * seed + 1) + 0.01).buffer).toString('base64');
}

export interface VoiceprintOwner {
  userId: string;
  privateKey: string;
  key: OwnerKey;
  release: BiometricConsentRecordRow;
  /** A permission given to an app before anything is stored. */
  grant: BiometricConsentRecordRow;
}

export const DELETIONS = ['withdrawal', 'delete my voiceprint', 'account deletion', 'retention sweep'] as const;
export type Deletion = (typeof DELETIONS)[number];

export type EnrollOptions = Partial<Pick<
  Parameters<typeof storeTemplateUnderRelease>[3], 'nodeWriteTimeoutMs' | 'onReservationUndone' | 'createOnly' | 'storageHost'
>>;

export interface VoiceprintOwners {
  create(): Promise<VoiceprintOwner>;
  /** A new consent after a withdrawal, with a new permission under it. */
  consentAgain(owner: VoiceprintOwner): Promise<VoiceprintOwner>;
  enroll(owner: VoiceprintOwner, seed: number, options?: EnrollOptions): Promise<void>;
  /** The ledger as it was for a voiceprint enrolled before TC-4655; the caller puts the entry on the node. */
  recordFormer(owner: VoiceprintOwner): Promise<void>;
  match(owner: VoiceprintOwner, seed: number): Promise<{ match: boolean } | string>;
  /** One pass of the retention sweep, `after` from now; the accounts it purged. */
  sweep(after?: number): Promise<string[]>;
  overview(owner: VoiceprintOwner): ReturnType<typeof biometricsOverview>;
  /** Runs one way of deleting; whether it reported the voiceprint as gone. */
  remove(owner: VoiceprintOwner, how: Deletion): Promise<boolean>;
  events(owner: VoiceprintOwner): Promise<string[]>;
}

export function voiceprintOwners(
  prisma: PrismaClient,
  node: { writer: BiometricsSpaceWriter; store: () => BiometricsTemplateStore },
): VoiceprintOwners {
  // PGlite can stamp two quick rows with one instant; their order must not depend on that.
  const spaced = async <T>(write: Promise<T>): Promise<T> => { const row = await write; await Bun.sleep(2); return row; };
  const eraseTemplate = nodeTemplateEraser(prisma, node.store);
  // "Delete my voiceprint" looks the key up while its own transaction is open: PGlite has one connection, so that lookup
  // is answered from here.
  const keys = new Map<string, OwnerKey>();
  const keyTable = { ethereumKey: { findFirst: async ({ where }: { where: { userId: string } }) => keys.get(where.userId) ?? null } };
  const management = {
    revoker: ledgerBiometricNodeRevoker,
    purger: nodeBiometricTemplatePurger(keyTable as unknown as PrismaClient, node.store),
  };
  const purge = { env: {}, purgeNodeTemplate: createNodeBiometricPurge(prisma, node.store) };
  const matcher = createBiometricsMatchService(prisma, { templateStore: node.store, threshold: () => 0.8 });

  const removals: Record<Deletion, (owner: VoiceprintOwner) => Promise<boolean>> = {
    async withdrawal({ userId }) {
      const result = await withdrawBiometricConsent(prisma, userId, context, management);
      return result.ok && !result.purgeFailed;
    },
    async 'delete my voiceprint'({ userId }) {
      const result = await deleteVoiceprint(prisma, userId, context, management);
      return result.ok && !result.purgeFailed;
    },
    async 'account deletion'({ userId }) {
      return await purgeBiometricsForAccountDeletion(prisma, userId, purge).then((result) => result.status === 'purged', () => false);
    },
    // Long after the last use: the inactivity limit.
    'retention sweep': async ({ userId }) => (await sweep(400 * DAY_MS)).includes(userId),
  };

  async function sweep(after = 0): Promise<string[]> {
    const pass = await runBiometricRetentionSweepOnce(prisma, { ...purge, now: () => new Date(Date.now() + after) });
    return pass.actions.filter((action) => !action.errorCode).map((action) => action.userId);
  }

  async function consent(userId: string): Promise<Pick<VoiceprintOwner, 'release' | 'grant'>> {
    const release = await spaced(recordRelease(prisma, userId, {
      purpose: 'voiceprint_self', signatureMethod: 'openkey_esign_checkbox', processingSurface: 'on_device',
      modelId: null, requesterDid: null, requesterName: null, requesterLegalEntity: null, expiresAt: null,
    }, context));
    const { id: _id, createdAt: _createdAt, familyConsent: _family, requesterTerms: _terms, ...carried } = release;
    const grant = await spaced(prisma.biometricConsentRecord.create({
      data: {
        ...carried, id: `${release.id}-grant`, eventType: 'delegation_granted', purpose: 'voiceprint_app_match', requesterOrigin: 'https://app.example',
        delegationCid: `bafy-${randomUUID()}`, expiresAt: new Date(Date.now() + 30 * DAY_MS),
      },
    }));
    return { release, grant };
  }

  return {
    async create() {
      const userId = `voiceprint-owner-${randomUUID()}`;
      const { address, privateKey } = Wallet.createRandom();
      await prisma.user.create({ data: { id: userId, email: `${userId}@example.test`, name: 'n', emailVerified: true } });
      const sealingContext = createSealingContext();
      const sealedBlob = await seal(privateKey, await deriveKeyForRecord(tee, { userId, sealingContext }));
      const key = await prisma.ethereumKey.create({
        data: { userId, address, publicKey: 'p', sealedBlob, sealingContext, keyType: 'MANAGED', custody: 'PERSONAL', isCanonicalTinyCloud: true },
        select: { id: true, userId: true, address: true, sealedBlob: true, sealingContext: true },
      });
      keys.set(userId, key);
      return { userId, privateKey, key, ...await consent(userId) };
    },
    consentAgain: async (owner) => ({ ...owner, ...await consent(owner.userId) }),
    async enroll({ userId, key, release }, seed, options = {}) {
      await spaced(storeTemplateUnderRelease(prisma, node.writer, () => new Date(), {
        userId, release, key, context, storageHost: null, eraseTemplate, ...options,
        template: {
          schema: 'tinycloud.biometrics.voiceprint/v1', embedding_fp32_b64: embedding(seed), dim: 64, model_id: 'm', model_version: '1',
          channel_type: 'close_talk', enrolled_speech_secs: 12, consent_record_id: release.id,
        },
      }));
    },
    async recordFormer({ release }) {
      await spaced(appendBiometricEvent(prisma, release, {
        eventType: 'template_stored', signatureMethod: 'openkey_session', context, modelId: 'm',
      }));
    },
    async match({ grant }, seed) {
      try {
        return await matcher.matchGrant(grant, { embedding_fp32_b64: embedding(seed), dim: 64, model_id: 'm' });
      } catch (error) {
        if (error instanceof MatchError) return `${error.failure.status} ${error.failure.body.error}`;
        throw error;
      }
    },
    sweep,
    overview: async ({ userId }) => await biometricsOverview(prisma, userId),
    remove: async (owner, how) => await spaced(removals[how](owner)),
    events: async ({ userId }) => (await biometricAuditLog(prisma, userId)).map((row) => row.eventType),
  };
}
