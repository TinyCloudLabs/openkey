// TC-4608: when Settings shows the Biometrics entry, and the client's handling of each API answer.
// Details: TC-4608
// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  biometricsCopy,
  BiometricsSettingsError,
  deleteVoiceprint,
  revokeBiometricDelegation,
  showsBiometricsEntry,
} from './biometrics-settings';

const overview = { enabled: false, hasHistory: true, delegations: [], activityLog: [] };
const answer = (status: number, body: unknown) => (async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;

describe('the Settings entry', () => {
  test('shows while the feature is on, or whenever the account has biometric history', () => {
    expect(showsBiometricsEntry({ enabled: false, hasHistory: false })).toBe(false);
    expect(showsBiometricsEntry({ enabled: true, hasHistory: false })).toBe(true);
    expect(showsBiometricsEntry({ enabled: false, hasHistory: true })).toBe(true);
    expect(showsBiometricsEntry(null)).toBe(false);
  });
});

describe('the client', () => {
  test('a revocation sends the CID encoded, with the cookie, and returns the new overview', async () => {
    const calls: Array<[string, RequestInit | undefined]> = [];
    const fetchImpl = (async (input: string, init?: RequestInit) => {
      calls.push([input, init]);
      return new Response(JSON.stringify({ overview, webhooks: [] }), { status: 200 });
    }) as unknown as typeof fetch;
    const result = await revokeBiometricDelegation('https://api.test', 'bafy/1', fetchImpl);
    expect(calls[0]![0]).toBe('https://api.test/api/biometrics/manage/delegations/bafy%2F1/revoke');
    expect(calls[0]![1]).toMatchObject({ method: 'POST', credentials: 'include' });
    expect(result.overview).toEqual(overview as never);
  });

  test('a revocation of access that already ended says so', async () => {
    const error = await revokeBiometricDelegation('https://api.test', 'x', answer(409, { error: 'not_active' })).catch((e) => e);
    expect(error).toBeInstanceOf(BiometricsSettingsError);
    expect(error.code).toBe('not_active');
  });

  test('a node that could not confirm the revocation asks for a retry, for a revocation and for a deletion', async () => {
    const revoke = await revokeBiometricDelegation('https://api.test', 'x', answer(503, { error: 'node_revocation_failed' })).catch((e) => e);
    expect(revoke).toBeInstanceOf(BiometricsSettingsError);
    expect(revoke.code).toBe('node_revocation_failed');
    expect(revoke.message).toBe('Could not revoke access on your TinyCloud node. Try again.');
    expect(revoke.message).toBe(biometricsCopy.nodeRevocationFailed);
    const removal = await deleteVoiceprint('https://api.test', answer(503, { error: 'node_revocation_failed' })).catch((e) => e);
    expect(removal).toBeInstanceOf(BiometricsSettingsError);
    expect(removal.code).toBe('node_revocation_failed');
    expect(removal.message).toBe(biometricsCopy.nodeRevocationFailed);
  });

  test('a deletion whose erasure did not finish is reported as pending, not as an error', async () => {
    expect(await deleteVoiceprint('https://api.test', answer(200, { purged: true, overview, webhooks: [] })))
      .toMatchObject({ purged: true });
    expect(await deleteVoiceprint('https://api.test', answer(503, { error: 'template_purge_failed', overview, webhooks: [] })))
      .toMatchObject({ purged: false });
    const nothing = await deleteVoiceprint('https://api.test', answer(409, { error: 'no_active_biometric_template' })).catch((e) => e);
    expect(nothing.code).toBe('no_active_biometric_template');
  });
});
