// Review models for the dev-only biometric harness and the component tests: a match-only voiceprint request,
// one that also reads the stored template, and one bundled with an ordinary permission. Details: TC-4607
import type { CapabilityGrant, CapabilityReviewModel } from '@openkey/capability-review';

export type BiometricFixtureScenario = 'match' | 'raw' | 'mixed';

const ADDRESS = '0x1111111111111111111111111111111111111111';
const space = (name: string) => `tinycloud:pkh:eip155:1:${ADDRESS}:${name}`;

function grant(service: string, spaceName: string, path: string, abilities: string[]): CapabilityGrant {
  const id = `${service}|${space(spaceName)}|${path}`;
  return {
    id,
    family: 'unknown',
    severity: 'sensitive',
    service,
    space: space(spaceName),
    path,
    owner: ADDRESS,
    ownedBySelf: true,
    displayLabel: `${service} ${path}`,
    metadataLabel: null,
    actions: abilities.map((ability) => ({
      id: `${id}|${ability}`,
      ability,
      verb: ability.slice(ability.lastIndexOf('/') + 1),
      required: true,
      selected: true,
      editable: false,
      caveats: [],
    })),
  } as unknown as CapabilityGrant;
}

export function biometricReviewFixture(scenario: BiometricFixtureScenario, reason = 'Label speakers in your meetings'): CapabilityReviewModel {
  const permissions: CapabilityGrant[] = [
    grant('tinycloud.biometrics', 'biometrics', 'voiceprint', scenario === 'raw'
      ? ['biometrics.voiceprint/match', 'tinycloud.kv/get']
      : ['biometrics.voiceprint/match']),
  ];
  if (scenario === 'mixed') permissions.push(grant('tinycloud.kv', 'default', 'notes', ['tinycloud.kv/get']));
  return {
    version: 1,
    protocol: 'tinycloud-siwe-recap',
    rawMessage: '',
    requester: {
      displayName: 'listen.example',
      verifiedOrigin: 'https://listen.example',
      appId: null,
      manifestName: null,
      manifestNameProvenance: 'none',
      manifestId: null,
      manifestIdProvenance: 'none',
      manifestDigest: null,
      domainWarning: false,
      originWarning: false,
    },
    reason: { text: reason, source: 'caller' },
    signer: { label: 'Key', address: ADDRESS, chainId: 1, provenance: 'managed' },
    expiry: null,
    immutable: null,
    metadataTrust: { status: 'unsigned', reason: 'no manifest' },
    permissions,
    parseWarnings: [],
  } as unknown as CapabilityReviewModel;
}
