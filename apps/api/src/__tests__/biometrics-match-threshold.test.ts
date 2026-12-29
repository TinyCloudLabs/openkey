// The similarity a match needs when no override is set, through the match service's own comparison.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { createBiometricsMatchService, matchThreshold } from '../services/biometrics-match';

const DIM = 400;
const override = process.env.BIOMETRICS_MATCH_THRESHOLD;
beforeAll(() => { delete process.env.BIOMETRICS_MATCH_THRESHOLD; });
afterAll(() => { if (override !== undefined) process.env.BIOMETRICS_MATCH_THRESHOLD = override; });

const encode = (values: number[]) => Buffer.from(new Float32Array(values).buffer).toString('base64');
/** Against a template of 400 ones: `(400 - 2 * opposed) / 400`, exactly. */
const probe = (opposed: number, first = 1) => encode(Array.from({ length: DIM }, (_, i) => (i === 0 ? first : i <= opposed ? -1 : 1)));

async function matches(embedding: string): Promise<boolean> {
  const at = Date.now();
  const row = (id: string, eventType: string, extra: object = {}) => ({
    id, userId: 'owner', eventType, createdAt: new Date(at - 10_000 + Number(id)), expiresAt: null, delegationCid: null, storageHost: null, storageOutcome: null, ...extra,
  });
  const grant = row('3', 'delegation_granted', { delegationCid: 'bafy-grant', purpose: 'voiceprint_app_match', expiresAt: new Date(at + 60_000) });
  const records = [row('1', 'release_granted'), row('2', 'template_stored', { storageOutcome: 'own_key' }), grant];
  const service = createBiometricsMatchService({
    biometricConsentRecord: { findMany: async () => records },
    user: { findUnique: async () => ({ lockedAt: null, reviewerHoldAt: null, tinyCloudManageKeyMode: null }) },
  } as never, {
    ownerKey: async () => ({ id: 'key', userId: 'owner', address: '0x0', sealedBlob: 'sealed', sealingContext: null }),
    templateStore: () => ({
      readTemplate: async () => ({ embedding_fp32_b64: encode(Array<number>(DIM).fill(1)), dim: DIM, model_id: 'm' }) as never,
      deleteTemplate: async () => 'absent' as const,
    }),
    recordUse: async () => undefined,
  });
  return (await service.matchGrant(grant as never, { embedding_fp32_b64: embedding, dim: DIM, model_id: 'm' })).match;
}

test('a similarity of 0.65 and above is a match, just below it is not', async () => {
  expect(await matches(probe(70))).toBe(true); // 0.65
  expect(await matches(probe(69))).toBe(true); // 0.655
  expect(await matches(probe(70, 0.99))).toBe(false); // 0.64999
  expect(await matches(probe(71))).toBe(false); // 0.645
  expect(await matches(probe(100))).toBe(false); // 0.5
});

test('the environment can still set another one', () => {
  expect(matchThreshold({ BIOMETRICS_MATCH_THRESHOLD: '0.8' })).toBe(0.8);
  expect(matchThreshold({})).toBe(0.65);
});
