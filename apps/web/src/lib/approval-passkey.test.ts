// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import {
  PasskeyPromptError,
  isPasskeyNotSupportedError,
  resolveApprovalPasskey,
  type ApprovalPasskeyAssertion,
  type ApprovalPasskeyNeed,
} from './approval-passkey';

const REQUIRED: ApprovalPasskeyNeed = {
  required: true,
  challengeToken: 'tok-1',
  options: { challenge: 'abc' },
} as unknown as ApprovalPasskeyNeed;

const ASSERTION: ApprovalPasskeyAssertion = {
  challengeToken: 'tok-1',
  response: { id: 'cred-1' } as unknown as ApprovalPasskeyAssertion['response'],
};

describe('isPasskeyNotSupportedError', () => {
  test('matches NotSupportedError directly or in cause chain, and SimpleWebAuthn unsupported error', () => {
    expect(isPasskeyNotSupportedError(Object.assign(new Error('not supported'), { name: 'NotSupportedError' }))).toBe(true);
    expect(isPasskeyNotSupportedError(new PasskeyPromptError(Object.assign(new Error('not supported'), { name: 'NotSupportedError' })))).toBe(true);
    expect(isPasskeyNotSupportedError(new PasskeyPromptError(new Error('WebAuthn is not supported in this browser')))).toBe(true);
  });

  test('does not match user cancellation or generic errors', () => {
    expect(isPasskeyNotSupportedError(Object.assign(new Error('cancelled'), { name: 'NotAllowedError' }))).toBe(false);
    expect(isPasskeyNotSupportedError(new PasskeyPromptError(Object.assign(new Error('cancelled'), { name: 'NotAllowedError' })))).toBe(false);
    expect(isPasskeyNotSupportedError(new PasskeyPromptError(Object.assign(new Error('aborted'), { name: 'AbortError' })))).toBe(false);
    expect(isPasskeyNotSupportedError(new Error('network error'))).toBe(false);
  });
});

describe('resolveApprovalPasskey', () => {
  test('skips the passkey prompt and returns passkeyUnsupported when runtime does not support passkeys', async () => {
    let called = false;
    const result = await resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: false,
      answer: async () => {
        called = true;
        return ASSERTION;
      },
    });
    expect(called).toBe(false);
    expect(result).toEqual({ passkeyUnsupported: true });
  });

  test('returns the passkey assertion when runtime supports passkeys and passkey is required', async () => {
    const result = await resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: true,
      answer: async () => ASSERTION,
    });
    expect(result).toEqual({ passkeyAssertion: ASSERTION });
  });

  test('returns empty object without prompting when passkey is not required', async () => {
    let called = false;
    const result = await resolveApprovalPasskey({ required: false }, {
      passkeysSupported: true,
      answer: async (need) => {
        if (need?.required) {
          called = true;
          return ASSERTION;
        }
        return undefined;
      },
    });
    expect(called).toBe(false);
    expect(result).toEqual({});
  });

  test('falls back to passkeyUnsupported when startAuthentication fails with NotSupportedError', async () => {
    const result = await resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: true,
      answer: async () => {
        throw new PasskeyPromptError(Object.assign(new Error('not supported'), { name: 'NotSupportedError' }));
      },
    });
    expect(result).toEqual({ passkeyUnsupported: true });
  });

  test('throws PasskeyPromptError when user cancels with NotAllowedError or AbortError', async () => {
    await expect(resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: true,
      answer: async () => {
        throw new PasskeyPromptError(Object.assign(new Error('cancelled'), { name: 'NotAllowedError' }));
      },
    })).rejects.toBeInstanceOf(PasskeyPromptError);

    await expect(resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: true,
      answer: async () => {
        throw new PasskeyPromptError(Object.assign(new Error('aborted'), { name: 'AbortError' }));
      },
    })).rejects.toBeInstanceOf(PasskeyPromptError);
  });
});
