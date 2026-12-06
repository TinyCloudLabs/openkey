// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { cancelTokenFromHash, cancelWithToken, inspectCancelToken } from './key-export-cancel';

const token = 'A'.repeat(43);

describe('the cancel link page (TC-1441)', () => {
  test('reads only a well-formed token from the fragment', () => {
    expect(cancelTokenFromHash(`#token=${token}`)).toBe(token);
    expect(cancelTokenFromHash(`token=${token}`)).toBe(token);
    expect(cancelTokenFromHash('#token=short')).toBeNull();
    expect(cancelTokenFromHash('')).toBeNull();
    expect(cancelTokenFromHash(`#token=${token}%3Cscript%3E`)).toBeNull();
  });

  test('inspecting posts the token without a cookie and never mutates', async () => {
    const calls: Array<[string, RequestInit]> = [];
    const fetcher = async (url: string, init: RequestInit) => {
      calls.push([url, init]);
      return new Response(JSON.stringify({ valid: true, active: true, status: 'PENDING_TIMELOCK', maskedAddress: '0x12...abcd', unlockAt: 'x' }));
    };
    expect(await inspectCancelToken(token, 'https://api.test', fetcher)).toMatchObject({ valid: true, maskedAddress: '0x12...abcd' });
    expect(calls).toHaveLength(1);
    expect(calls[0]![0]).toBe('https://api.test/api/key-exports/cancel-token/inspect');
    expect(calls[0]![1]).toMatchObject({ method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer' });
  });

  test('cancel and freeze report their outcome; an invalid or spent link says so', async () => {
    const reply = (status: number, body: unknown) => async () => new Response(JSON.stringify(body), { status });
    expect(await cancelWithToken(token, 'cancel_and_lock_account', '', reply(200, { valid: true, cancelled: true, locked: true })))
      .toEqual({ ok: true, cancelled: true, locked: true });
    expect(await cancelWithToken(token, 'cancel', '', reply(200, { valid: false }))).toEqual({ ok: false, reason: 'invalid' });
    expect(await cancelWithToken(token, 'cancel', '', reply(429, { valid: false }))).toEqual({ ok: false, reason: 'busy' });
    expect(await cancelWithToken(token, 'cancel', '', async () => { throw new Error('offline'); })).toEqual({ ok: false, reason: 'failed' });
  });
});
