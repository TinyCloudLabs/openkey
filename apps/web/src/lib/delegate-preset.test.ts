// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { PERMISSION_PRESETS, encodeBase58btc, presetPermissionEntries } from '@openkey/capability-review';
import { PRESET_STOP_COPY, presetLinkHasPreparedFragment, presetLinkStop, presetRequestFields, presetRequestedPermissions, readPresetLink } from './delegate-preset';
import { approvalStop } from '@openkey/sdk/approval-copy';

// The published did:key example (an Ed25519 key) and its JWK `x`.
const DID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const DID_X = 'Lm_M42cB3HkUiODQsXRcweM6TByfzEHGO9ND274JcOY';
const PRESET = 'courier-manager.1';

function didFor(prefix: number[], length: number): string {
  const bytes = new Uint8Array(prefix.length + length);
  bytes.set(prefix);
  for (let i = prefix.length; i < bytes.length; i += 1) bytes[i] = (i * 37) & 0xff;
  return `did:key:z${encodeBase58btc(bytes)}`;
}

function read(query: string, embedActive = false) {
  return readPresetLink(new URLSearchParams(query), { embedActive });
}

function q(fields: Record<string, string>): string {
  return new URLSearchParams(fields).toString();
}

describe('readPresetLink', () => {
  test('a link without `preset` is not a preset link', () => {
    expect(read('')).toBeNull();
    expect(read(q({ did: DID, jwk: 'e30' }))).toBeNull();
    expect(read(q({ did: DID, host: 'https://node.tinycloud.xyz', expiry: '30d' }))).toBeNull();
  });

  test('reads the preset, the session key from `did`, and the optional host and expiry', () => {
    const link = read(q({ preset: PRESET, did: DID }));
    expect(link).toEqual({
      ok: true,
      id: PRESET,
      preset: PERMISSION_PRESETS[PRESET],
      did: DID,
      jwk: { kty: 'OKP', crv: 'Ed25519', x: DID_X },
      expiry: '',
    });
    const full = read(q({ preset: PRESET, did: DID, host: 'https://node.tinycloud.xyz', expiry: '14d' }));
    expect(full?.ok && full.expiry).toBe('14d');
    // Parameter order does not matter.
    expect(read(q({ expiry: '30d', did: DID, preset: PRESET }))?.ok).toBe(true);
  });

  test('expiry up to the preset limit, in every accepted form, is allowed', () => {
    for (const expiry of ['30d', '14d', '1h', '720h', '43200m', '2592000s', '2592000000', '4w']) {
      expect(read(q({ preset: PRESET, did: DID, expiry }))?.ok, expiry).toBe(true);
    }
  });

  test('expiry past the preset limit stops the link as one from another version', () => {
    for (const expiry of ['31d', '5w', '365d', '2592000001', '721h']) {
      expect(read(q({ preset: PRESET, did: DID, expiry })), expiry).toEqual({ ok: false, problem: 'unknown' });
    }
  });

  test('an expiry it cannot read is garbled', () => {
    for (const expiry of ['', '0', '-1d', 'soon', '30 days', 'Infinity', '1y', '1e3']) {
      expect(read(q({ preset: PRESET, did: DID, expiry })), JSON.stringify(expiry)).toEqual({ ok: false, problem: 'garbled' });
    }
  });

  test('any parameter outside the allowlist is garbled', () => {
    for (const extra of [
      'jwk', 'relayJwk', 'transportVersion', 'permissions', 'reason', 'callback', 'expiryChangeable',
      'deviceTransactionId', 'approvalRequestId', 'address', 'prefix', 'utm_source', 'made-up', 'Preset', 'DID',
    ]) {
      expect(read(`${q({ preset: PRESET, did: DID })}&${encodeURIComponent(extra)}=x`), extra).toEqual({ ok: false, problem: 'garbled' });
      expect(read(`${q({ preset: PRESET, did: DID })}&${encodeURIComponent(extra)}=`), `${extra}=`).toEqual({ ok: false, problem: 'garbled' });
    }
  });

  test('a repeated parameter is garbled', () => {
    for (const key of ['preset', 'did', 'host', 'expiry']) {
      const base = q({ preset: PRESET, did: DID, host: 'https://node.tinycloud.xyz', expiry: '14d' });
      const value = key === 'preset' ? PRESET : key === 'did' ? DID : key === 'host' ? 'https://node.tinycloud.xyz' : '14d';
      expect(read(`${base}&${key}=${encodeURIComponent(value)}`), key).toEqual({ ok: false, problem: 'garbled' });
    }
  });

  test('an empty preset is garbled; an unknown or retired one is from another version', () => {
    expect(read(q({ preset: '', did: DID }))).toEqual({ ok: false, problem: 'garbled' });
    expect(read(`preset&did=${DID}`)).toEqual({ ok: false, problem: 'garbled' });
    for (const id of ['courier-manager.0', 'courier-manager.2', 'courier-manager', 'COURIER-MANAGER.1', ' courier-manager.1', 'made-up', '__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      expect(read(q({ preset: id, did: DID })), id).toEqual({ ok: false, problem: 'unknown' });
    }
  });

  test('a did that is not an Ed25519 did:key is garbled', () => {
    for (const did of [
      '',
      'did:key:',
      'did:key:z',
      DID.slice(0, -1),
      `${DID}x`,
      `${DID}#${DID.slice(8)}`,
      `${DID}/path`,
      ` ${DID}`,
      DID.replace('did:key:', 'did:KEY:'),
      DID.replace('did:key:z', 'did:key:m'),
      DID.replace('did:key:', 'did:web:'),
      'did:pkh:eip155:1:0x0000000000000000000000000000000000000001',
      'https://example.com',
      didFor([0xe7, 0x01], 33), // secp256k1
      didFor([0xec, 0x01], 32), // X25519
      didFor([0xed, 0x01], 31),
      didFor([0xed, 0x01], 33),
    ]) {
      expect(read(q({ preset: PRESET, did })), did).toEqual({ ok: false, problem: 'garbled' });
    }
    expect(read(`preset=${PRESET}`)).toEqual({ ok: false, problem: 'garbled' });
  });

  test('an empty host is garbled', () => {
    expect(read(q({ preset: PRESET, did: DID, host: '' }))).toEqual({ ok: false, problem: 'garbled' });
  });

  test('the embed parameters are allowed only on an embedded page', () => {
    const embed = q({ preset: PRESET, did: DID, embed: '1', origin: 'https://tinycloud.xyz', requestId: 'abc' });
    expect(read(embed, true)?.ok).toBe(true);
    expect(read(embed, false)).toEqual({ ok: false, problem: 'garbled' });
    expect(read(`${embed}&jwk=e30`, true)).toEqual({ ok: false, problem: 'garbled' });
    expect(read(`${embed}&embed=1`, true)).toEqual({ ok: false, problem: 'garbled' });
  });
});

describe('presetLinkHasPreparedFragment', () => {
  const has = (search: string, hash: string) => presetLinkHasPreparedFragment({ search, hash });

  test('is true for any `preset` parameter next to a prepared-request fragment', () => {
    for (const search of [`?preset=${PRESET}&did=${DID}`, '?preset=', '?preset', `?preset=${PRESET}&preset=${PRESET}`, '?did=x&%70reset=y']) {
      expect(has(search, '#tv2=e30')).toBe(true);
      expect(has(search, '#tv1.reference')).toBe(true);
    }
  });

  test('is false without a `preset` parameter or without such a fragment', () => {
    for (const search of ['', '?transportVersion=2', `?did=${DID}&jwk=e30`, '?presets=x', '?reason=preset']) expect(has(search, '#tv2=e30')).toBe(false);
    for (const hash of ['', '#', '#details']) expect(has(`?preset=${PRESET}`, hash)).toBe(false);
  });
});

describe('presetLinkStop', () => {
  test('is the S1 stop with the preset copy', () => {
    const base = approvalStop('S1');
    for (const problem of ['unknown', 'garbled'] as const) {
      const stop = presetLinkStop(problem);
      expect(stop.id).toBe('S1');
      expect(stop.support).toEqual(base.support);
      expect(stop.buttons).toEqual(base.buttons);
      expect(stop.title).toBe(PRESET_STOP_COPY.title);
      expect(stop.body).toBe(PRESET_STOP_COPY[problem]);
      expect(stop.extra).toBeUndefined();
    }
    expect(presetLinkStop('unknown').body).toBe('This approval link is from a different version of the app that sent it. Ask it for a fresh link.');
    expect(presetLinkStop('garbled').body).toBe('This link looks garbled. Get a fresh link from the app or agent that sent it.');
  });

  test('copy has no em dashes', () => {
    for (const text of Object.values(PRESET_STOP_COPY)) expect(text).not.toContain('\u2014');
    for (const problem of ['unknown', 'garbled'] as const) expect(JSON.stringify(presetLinkStop(problem))).not.toContain('\u2014');
  });
});

describe('preset request fields', () => {
  test('a preset link sends its preset ID and did, and shows the preset permissions', () => {
    const link = read(q({ preset: PRESET, did: DID }));
    if (!link?.ok) throw new Error('expected a preset link');
    expect(presetRequestFields(link)).toEqual({ preset: PRESET, did: DID });
    expect(presetRequestedPermissions(link)).toEqual(presetPermissionEntries(PERMISSION_PRESETS[PRESET]));
    // A copy the page may change without touching the frozen table.
    const copy = presetRequestedPermissions(link);
    copy[0].actions.push('x');
    expect(PERMISSION_PRESETS[PRESET].permissions[0].actions).not.toContain('x');
  });
});
