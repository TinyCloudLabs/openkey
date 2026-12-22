// The Once tier is narrow (broad secret or decryption access); the Sensitive
// tier that drives renewal opt-in is broad (any grant reaching secret data or
// decryption).
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { parseCapabilityReview, type CapabilityReviewModel } from '../../../../packages/capability-review/src/index';
import { FIXTURE_META, makeRecapResource, siweWithResources } from '../../../../packages/capability-review/test/fixtures/index';
import { initialApprovalRenewalStartsTicked, isOnceTier, renewalNeedsSensitiveConfirm, renewalStartsTicked } from './renewal-default';

const OWNER = `did:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}`;

function grants(att: Record<string, Record<string, unknown[]>>): CapabilityReviewModel['permissions'] {
  return parseCapabilityReview({
    message: siweWithResources([makeRecapResource(att)]),
    signer: { label: 'Key', address: FIXTURE_META.address, chainId: FIXTURE_META.chainId, provenance: 'managed' },
    editable: true,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    reason: { text: '', source: 'none' },
    requester: {
      displayName: 'courier.tinycloud.xyz', verifiedOrigin: 'https://courier.tinycloud.xyz', appId: null,
      manifestName: null, manifestNameProvenance: 'none', manifestId: null, manifestIdProvenance: 'none',
      manifestDigest: null, domainWarning: false, originWarning: false,
    },
    requesterAddress: null,
    requesterVerified: false,
  }).permissions;
}

const ordinary = grants({ [`${FIXTURE_META.ownSpace}/kv/courier/`]: { 'tinycloud.kv/get': [{}], 'tinycloud.kv/put': [{}] } });
// App-scoped encryption prefix (kind = "prefix"): sensitive but NOT broad-once.
const decrypt = grants({
  [`${FIXTURE_META.ownSpace}/kv/courier/`]: { 'tinycloud.kv/get': [{}] },
  [`urn:tinycloud:encryption:${OWNER}:default/apps/xyz.tinycloud.courier/`]: { 'tinycloud.encryption/decrypt': [{}] },
});
// Named secret: sensitive but NOT broad-once.
const secret = grants({ [`${FIXTURE_META.ownSpace}/kv/vault/secrets/DEPLOY_KEY`]: { 'tinycloud.kv/get': [{}] } });
// Whole-network decrypt (kind = "network"): broad-once.
const wholeNetworkDecrypt = grants({
  [`urn:tinycloud:encryption:${OWNER}:default`]: { 'tinycloud.encryption/decrypt': [{}] },
});
// Whole-vault KV read (empty name tail): broad-once.
const wholeVault = grants({ [`${FIXTURE_META.ownSpace}/kv/vault/secrets/`]: { 'tinycloud.kv/get': [{}] } });
const signingKeyCreate = grants({
  [`urn:tinycloud:signing:${OWNER}:credentials/email-forum`]: { 'tinycloud.signing/key.create': [{}] },
});
const signingKbJwt = grants({
  [`urn:tinycloud:signing:${OWNER}:credentials/email-forum`]: {
    'tinycloud.signing/sign.kb-jwt': [
      { allowedDisclosures: ['/emailDomain'], allowedAudiences: ['https://forum.example.com'] },
    ],
  },
});

describe('the renewal box starts ticked', () => {
  test('only for a signed standing purpose', () => {
    expect(renewalStartsTicked('standing', ordinary)).toBe(true);
    expect(renewalStartsTicked('task', ordinary)).toBe(false);
    expect(renewalStartsTicked(undefined, ordinary)).toBe(false);
    expect(renewalStartsTicked('Standing', ordinary)).toBe(false);
  });

  test('never for a Sensitive request (decrypt or reading a secret), whatever the purpose', () => {
    expect(renewalStartsTicked('standing', decrypt)).toBe(false);
    expect(renewalStartsTicked('standing', secret)).toBe(false);
    expect(renewalStartsTicked('standing', wholeNetworkDecrypt)).toBe(false);
    expect(renewalStartsTicked('standing', wholeVault)).toBe(false);
    expect(renewalStartsTicked('standing', signingKeyCreate)).toBe(false);
    expect(renewalStartsTicked('standing', signingKbJwt)).toBe(false);
  });
});

describe('isOnceTier (narrowed: broad-only; drives the 1h expiry start)', () => {
  test('plain KV access is not broad-once', () => {
    expect(isOnceTier(ordinary)).toBe(false);
  });

  test('a named secret follows the app ask, so it is NOT broad-once', () => {
    expect(isOnceTier(secret)).toBe(false);
  });

  test('an app-scoped encryption prefix follows the app ask, so it is NOT broad-once', () => {
    expect(isOnceTier(decrypt)).toBe(false);
  });

  test('whole-network decrypt (bare network URN) is broad-once', () => {
    expect(isOnceTier(wholeNetworkDecrypt)).toBe(true);
  });

  test('whole-vault KV read (empty name tail) is broad-once', () => {
    expect(isOnceTier(wholeVault)).toBe(true);
  });
});

describe('renewalNeedsSensitiveConfirm (broad: drives renewal opt-in and the D7 confirm)', () => {
  test('plain KV access asks for nothing', () => {
    expect(renewalNeedsSensitiveConfirm(ordinary)).toBe(false);
  });

  test('every grant that reaches secret data or decryption asks', () => {
    expect(renewalNeedsSensitiveConfirm(decrypt)).toBe(true);
    expect(renewalNeedsSensitiveConfirm(secret)).toBe(true);
    expect(renewalNeedsSensitiveConfirm(wholeNetworkDecrypt)).toBe(true);
    expect(renewalNeedsSensitiveConfirm(wholeVault)).toBe(true);
    expect(renewalNeedsSensitiveConfirm(signingKeyCreate)).toBe(true);
    expect(renewalNeedsSensitiveConfirm(signingKbJwt)).toBe(true);
  });
});

describe('initialApprovalRenewalStartsTicked (pre-SIWE default)', () => {
  const space = FIXTURE_META.ownSpace;

  test('ticks standing ordinary scoped KV and personal compute/execute requests upfront', () => {
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.kv', space, path: 'notes/', actions: ['tinycloud.kv/get', 'tinycloud.kv/put'] },
    ])).toBe(true);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.compute', space, path: 'bindings/am-i-in-region', actions: ['tinycloud.compute/execute'] },
    ])).toBe(true);
  });

  test('stays unticked for tasks, missing purpose, secrets, encryption, decrypt, host, or root scope', () => {
    expect(initialApprovalRenewalStartsTicked('task', [
      { service: 'tinycloud.kv', space, path: 'notes/', actions: ['tinycloud.kv/get'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked(undefined, [
      { service: 'tinycloud.kv', space, path: 'notes/', actions: ['tinycloud.kv/get'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.kv', space, path: 'vault/secrets/DEPLOY_KEY', actions: ['tinycloud.kv/get'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.encryption', space, path: 'apps/xyz/', actions: ['tinycloud.encryption/decrypt'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.kv', space, path: '', actions: ['tinycloud.kv/get'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.space', space, path: 'notes/', actions: ['tinycloud.space/host'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      {
        service: 'tinycloud.signing',
        space: `urn:tinycloud:signing:${OWNER}:credentials/email-forum`,
        path: '',
        actions: ['tinycloud.signing/key.create'],
      },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.compute', space, path: 'bindings/am-i-in-region', actions: ['tinycloud.compute/bind'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.compute', space, path: 'artifacts/bafkreigw2eyevaox3iiymlamg3uwmm7ipldvfytdmncmaomvk4y5x6nip4', actions: ['tinycloud.compute/deploy'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      { service: 'tinycloud.compute', space, path: 'bindings/', actions: ['tinycloud.compute/*'] },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      {
        service: 'tinycloud.compute',
        space: `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:secrets`,
        path: 'bindings/am-i-in-region',
        actions: ['tinycloud.compute/execute'],
      },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      {
        service: 'tinycloud.compute',
        space: `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:SECRETS`,
        path: 'bindings/am-i-in-region',
        actions: ['tinycloud.compute/execute'],
      },
    ])).toBe(false);
    expect(initialApprovalRenewalStartsTicked('standing', [
      {
        service: 'tinycloud.compute',
        space: `tinycloud:pkh:eip155:${FIXTURE_META.chainId}:${FIXTURE_META.address}:biometrics`,
        path: 'bindings/face-check',
        actions: ['tinycloud.compute/execute'],
      },
    ])).toBe(false);
  });

  test('exempts only the exact reserved bot-history key with decrypt/key.create', () => {
    const network = `urn:tinycloud:encryption:${OWNER}:default`;
    const botHistory = `${network}/secrets/scoped/tinychat-bot-history/bot-history`;
    const otherOwner = `urn:tinycloud:encryption:did:pkh:eip155:${FIXTURE_META.chainId}:0x0000000000000000000000000000000000000001:default/secrets/scoped/tinychat-bot-history/bot-history`;

    for (const actions of [
      ['tinycloud.encryption/decrypt', 'tinycloud.encryption/key.create'],
      ['tinycloud.encryption/decrypt'],
      ['tinycloud.encryption/key.create'],
    ]) {
      const botGrants = grants({ [botHistory]: Object.fromEntries(actions.map((a) => [a, [{}]])) });
      expect(isOnceTier(botGrants)).toBe(false);
      expect(renewalNeedsSensitiveConfirm(botGrants)).toBe(false);
      expect(renewalStartsTicked('standing', botGrants)).toBe(true);
      expect(renewalStartsTicked('task', botGrants)).toBe(false);
      expect(initialApprovalRenewalStartsTicked('standing', [
        { service: 'tinycloud.encryption', space: 'encryption', path: botHistory, actions },
      ])).toBe(true);
      expect(initialApprovalRenewalStartsTicked('task', [
        { service: 'tinycloud.encryption', space: 'encryption', path: botHistory, actions },
      ])).toBe(false);
    }

    for (const [path, actions] of [
      [`${network}/secrets/scoped/tinychat-bot-history/`, ['tinycloud.encryption/decrypt']],
      [`${network}/secrets/scoped/tinychat-bot-history/other`, ['tinycloud.encryption/decrypt']],
      [`${network}/secrets/bot-history`, ['tinycloud.encryption/decrypt']],
      [`${network}/secrets/scoped/software-factory/foo`, ['tinycloud.encryption/decrypt']],
      [botHistory, ['tinycloud.encryption/decrypt', 'tinycloud.encryption/key.delete']],
      [botHistory, ['tinycloud.encryption/*']],
    ] as const) {
      const badGrants = grants({ [path]: Object.fromEntries(actions.map((a) => [a, [{}]])) });
      expect(renewalNeedsSensitiveConfirm(badGrants), `${path} ${actions}`).toBe(true);
      expect(renewalStartsTicked('standing', badGrants), `${path} ${actions}`).toBe(false);
      expect(initialApprovalRenewalStartsTicked('standing', [
        { service: 'tinycloud.encryption', space: 'encryption', path, actions: [...actions] },
      ]), `${path} ${actions}`).toBe(false);
    }

    const foreignGrants = grants({ [otherOwner]: { 'tinycloud.encryption/decrypt': [{}], 'tinycloud.encryption/key.create': [{}] } });
    expect(renewalNeedsSensitiveConfirm(foreignGrants)).toBe(true);
    expect(renewalStartsTicked('standing', foreignGrants)).toBe(false);
  });
});
