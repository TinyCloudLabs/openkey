import { describe, expect, test } from 'bun:test';
import {
  permissionOption,
  prepareDelegationSession,
  sessionAbilitiesFromPermissions,
  validatePermissions,
} from '../routes/delegate-session';
import {
  delegateErrorResponse,
  normalizeDelegateReason,
  shortServiceName,
} from '../routes/delegate-validation';
import {
  buildSummaryStatements,
  parseCapabilityReview,
} from '../../../../packages/capability-review/src/index';

const base = { service: 'kv', space: 'tinycloud:space:default', path: '', actions: ['tinycloud.kv/list'] };

function refusalFor(permissions: unknown) {
  try {
    validatePermissions(permissions);
  } catch (err) {
    return delegateErrorResponse(err, 'Invalid permissions', 'invalid_permissions');
  }

  throw new Error('Expected permissions to be refused');
}

describe('validatePermissions', () => {
  test('accepts an entry with no narrowing fields and drops unknown fields', () => {
    const result = validatePermissions([{ ...base, skipPrefix: true, description: 'note' }]);

    expect(result).toEqual([base]);
    expect(Object.keys(result[0] ?? {})).not.toContain('skipPrefix');
    expect(Object.keys(result[0] ?? {})).not.toContain('description');
  });

  test('accepts caveats that restrict nothing', () => {
    expect(validatePermissions([{ ...base, caveats: [] }])).toEqual([base]);
    expect(validatePermissions([{ ...base, caveats: [{}] }])).toEqual([base]);
    expect(validatePermissions([{ ...base, caveats: undefined }])).toEqual([base]);
  });

  test.each<[string, unknown]>([
    ['non-empty array', [{ maxSize: 10 }]],
    ['string', 'x'],
    ['number', 1],
    ['null', null],
    ['object', {}],
    ['array of non-objects', [1]],
  ])('refuses caveats given as %s', (_label, caveats) => {
    const payload = refusalFor([{ ...base, caveats }]);

    expect(payload.code).toBe('invalid_permissions');
    expect(payload.error).toBe(
      `permissions[0] includes a limit (caveats) that this approval can't carry, so a request that needs the limit can't be made this way. Nothing was approved.`,
    );
  });

  test.each<[string, Record<string, unknown>]>([
    ['expiry', { expiry: 1700000000 }],
    ['expiryMs', { expiryMs: 1700000000000 }],
    ['expiry null', { expiry: null }],
    ['expiryMs null', { expiryMs: null }],
  ])('refuses per-entry %s', (_label, extra) => {
    const payload = refusalFor([{ ...base, ...extra }]);

    expect(payload.code).toBe('invalid_permissions');
    expect(payload.error).toBe(
      `permissions[0] sets its own expiry (${Object.keys(extra)[0]}). Set one expiry for the whole request instead. Nothing was approved.`,
    );
  });

  test('refusal messages never contain the offending value', () => {
    const payload = refusalFor([{ ...base, expiryMs: 1700000000000 }]);

    expect(payload.error).not.toContain('1700000000000');
  });

  test('refuses the whole request when any entry carries a refused field', () => {
    expect(() => validatePermissions([base, { ...base, expiryMs: 5 }])).toThrow();
    expect(() => validatePermissions([base, { ...base, caveats: [{ maxSize: 1 }] }])).toThrow();
  });
});

describe('normalizeDelegateReason', () => {
  test('accepts optional caller context and trims whitespace', () => {
    expect(normalizeDelegateReason('  Allow CLI access\nfor a deploy.  ')).toBe('Allow CLI access for a deploy.');
  });

  test('omits blank or non-string reasons', () => {
    expect(normalizeDelegateReason('   ')).toBeUndefined();
    expect(normalizeDelegateReason({ reason: 'nope' })).toBeUndefined();
  });
});

describe('tinycloud.courier delegation validation and session preparation', () => {
  const address = '0x1111111111111111111111111111111111111111';
  const chainId = 1;
  const roomId = 'ch_01J9Z2K4M8N0P3Q5R7S9T1V3W5';
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' };
  const allCourierVerbs = [
    'room.create',
    'room.admit',
    'room.remove',
    'invite.issue',
    'agent.add',
    'room.post',
    'room.join',
  ] as const;

  test('shortServiceName maps tinycloud.courier and courier to courier', () => {
    expect(shortServiceName('tinycloud.courier')).toBe('courier');
    expect(shortServiceName('courier')).toBe('courier');
  });

  test('validatePermissions accepts all 7 abilities across rooms/ and rooms/<roomId> and rejects caveats or per-entry expiry', () => {
    for (const path of ['rooms/', `rooms/${roomId}`]) {
      const entry = {
        service: 'tinycloud.courier',
        space: 'agents',
        path,
        actions: allCourierVerbs.map((verb) => `tinycloud.courier/${verb}`),
      };
      expect(validatePermissions([entry])).toEqual([entry]);
      expect(refusalFor([{ ...entry, caveats: [{ room: roomId }] }]).code).toBe('invalid_permissions');
      expect(refusalFor([{ ...entry, expiryMs: 1700000000000 }]).code).toBe('invalid_permissions');
    }
  });

  test('sessionAbilitiesFromPermissions, permissionOption, and prepareDelegationSession round-trip cleanly with capability-review', () => {
    const permissions = [
      {
        service: 'tinycloud.courier',
        space: 'agents',
        path: 'rooms/',
        actions: [
          'tinycloud.courier/room.create',
          'tinycloud.courier/room.admit',
          'tinycloud.courier/room.remove',
          'tinycloud.courier/invite.issue',
          'tinycloud.courier/agent.add',
          'tinycloud.courier/room.post',
        ],
      },
      {
        service: 'tinycloud.courier',
        space: 'agents',
        path: `rooms/${roomId}`,
        actions: ['tinycloud.courier/room.join'],
      },
    ];

    const abilities = sessionAbilitiesFromPermissions(permissions, { address, chainId });
    const agentsSpace = `tinycloud:pkh:eip155:${chainId}:${address}:agents`;
    expect(abilities.spaceAbilities[agentsSpace]?.courier?.['rooms/']).toEqual(permissions[0]!.actions);
    expect(abilities.spaceAbilities[agentsSpace]?.courier?.[`rooms/${roomId}`]).toEqual([
      'tinycloud.courier/room.join',
    ]);

    const prepared = prepareDelegationSession({
      address,
      chainId,
      prefix: 'agents',
      jwk,
      permissions,
      expiryMs: 3600_000,
    });
    expect(prepared.permissions.every((option) => option.label === 'Courier')).toBe(true);

    const model = parseCapabilityReview({
      message: prepared.prepared.siwe,
      signer: { label: 'Test signer', address, chainId, provenance: 'managed' },
      editable: true,
      metadataTrust: { status: 'unsigned', reason: 'no manifest' },
      reason: { text: '', source: 'none' },
      requester: {
        displayName: 'courier.tinycloud.xyz',
        verifiedOrigin: null,
        appId: null,
        manifestName: null,
        manifestNameProvenance: 'none',
        manifestId: null,
        manifestIdProvenance: 'none',
        manifestDigest: null,
        domainWarning: false,
        originWarning: false,
      },
    });
    expect(model.permissions).toHaveLength(2);
    expect(model.permissions.every((grant) => grant.family === 'courier')).toBe(true);

    const serverActionKeys = prepared.permissions.flatMap((option) => option.actions.map((action) => action.key)).sort();
    const reviewActionIds = model.permissions.flatMap((grant) => grant.actions.map((action) => action.id)).sort();
    expect(reviewActionIds).toEqual(serverActionKeys);

    const summary = buildSummaryStatements(model.permissions);
    expect(summary.some((row) => row.primaryText === 'Post messages as you in your Courier rooms')).toBe(true);
    expect(summary.some((row) => row.primaryText === `Join Courier room \`${roomId}\``)).toBe(true);
    expect(summary.some((row) => /Unrecognized|Unknown/.test(row.primaryText))).toBe(false);

    // Narrowing out room.remove works through prepareDelegationSession actionKeys.
    const withoutRemove = serverActionKeys.filter((key) => !key.endsWith('\0tinycloud.courier/room.remove'));
    const narrowed = prepareDelegationSession({
      address,
      chainId,
      prefix: 'agents',
      jwk,
      permissions,
      actionKeys: withoutRemove,
      expiryMs: 3600_000,
    });
    expect(narrowed.edited).toBe(true);
    expect(narrowed.selectedActionKeys.some((key) => key.endsWith('\0tinycloud.courier/room.remove'))).toBe(false);
  });

  test('permissionOption labels courier entries as Courier', () => {
    const option = permissionOption({
      service: 'courier',
      space: `tinycloud:pkh:eip155:${chainId}:${address}:agents`,
      path: `rooms/${roomId}`,
      actions: ['tinycloud.courier/room.join'],
    });
    expect(option.label).toBe('Courier');
  });
});
