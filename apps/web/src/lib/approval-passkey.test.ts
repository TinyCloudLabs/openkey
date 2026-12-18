// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { ApprovalStepUpCancelled, ApprovalStepUpExpired } from './approval-step-up';
import {
  PasskeyPromptError,
  approvalNeedsPasskeyPrompt,
  approvalStepUpCancelledMessage,
  approvalStepUpExpiredMessage,
  isPasskeyApprovalRefusal,
  isPasskeyNotSupportedError,
  passkeyPromptFailureKind,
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
  const STEP_UP = {
    methods: ['email', 'qr_passkey'],
    sessionSkipEligible: true,
    callerLabel: 'Example Desktop',
    managedSigning: false,
  } as const;
  const WITH_STEP_UP = { ...REQUIRED, stepUp: STEP_UP } as unknown as ApprovalPasskeyNeed;
  const notSupported = () => new PasskeyPromptError(Object.assign(new Error('not supported'), { name: 'NotSupportedError' }));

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

  test('returns empty object without prompting while this session skips checks for the app', async () => {
    let called = false;
    const need = {
      ...WITH_STEP_UP,
      sessionTrust: { id: 'trust-1', callerLabel: 'Example Desktop', idleExpiresAt: 'x', absoluteExpiresAt: 'y' },
    } as unknown as ApprovalPasskeyNeed;
    const result = await resolveApprovalPasskey(need, {
      passkeysSupported: false,
      answer: async () => {
        called = true;
        return ASSERTION;
      },
      stepUp: async () => {
        called = true;
        return 'step-up-1';
      },
    });
    expect(called).toBe(false);
    expect(result).toEqual({});
  });

  test('opens the step-up dialog instead of the passkey prompt when the window has no passkeys', async () => {
    let prompted = false;
    let asked: unknown = null;
    const result = await resolveApprovalPasskey(WITH_STEP_UP, {
      passkeysSupported: false,
      answer: async () => {
        prompted = true;
        return ASSERTION;
      },
      stepUp: async (need) => {
        asked = need;
        return 'step-up-1';
      },
    });
    expect(prompted).toBe(false);
    expect(result).toEqual({ approvalStepUpId: 'step-up-1' });
    expect((asked as { stepUp: unknown; challengeToken: string }).stepUp).toEqual(STEP_UP);
    expect((asked as { challengeToken: string }).challengeToken).toBe('tok-1');
  });

  test('opens the step-up dialog when the passkey prompt fails with NotSupportedError', async () => {
    const result = await resolveApprovalPasskey(WITH_STEP_UP, {
      passkeysSupported: true,
      answer: async () => { throw notSupported(); },
      stepUp: async () => 'step-up-2',
    });
    expect(result).toEqual({ approvalStepUpId: 'step-up-2' });
  });

  test('a NotSupportedError without other ways to confirm stays a passkey error', async () => {
    let asked = false;
    const failure = resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: true,
      answer: async () => { throw notSupported(); },
      stepUp: async () => {
        asked = true;
        return 'step-up-3';
      },
    });
    await expect(failure).rejects.toBeInstanceOf(PasskeyPromptError);
    expect(asked).toBe(false);
  });

  test('closing the step-up dialog is a cancelled prompt that asks for another tap', async () => {
    const failure = resolveApprovalPasskey(WITH_STEP_UP, {
      passkeysSupported: false,
      stepUp: async () => { throw new ApprovalStepUpCancelled(); },
    });
    await expect(failure).rejects.toBeInstanceOf(PasskeyPromptError);
    await expect(failure).rejects.toMatchObject({ kind: 'cancelled', message: approvalStepUpCancelledMessage });
  });

  test('an expired step-up challenge is a typed refusal, so the screen fetches a fresh offer', async () => {
    const failure = resolveApprovalPasskey(WITH_STEP_UP, {
      passkeysSupported: false,
      stepUp: async () => { throw new ApprovalStepUpExpired(); },
    });
    await expect(failure).rejects.toBeInstanceOf(PasskeyPromptError);
    await expect(failure).rejects.toMatchObject({ code: 'step_up_challenge_expired', message: approvalStepUpExpiredMessage });
    const error = await failure.catch((cause: unknown) => cause);
    expect(isPasskeyApprovalRefusal(error)).toBe(true);
    // A dialog closed by the person is not a refusal: the same offer is still good for another tap.
    const closed = await resolveApprovalPasskey(WITH_STEP_UP, {
      passkeysSupported: false,
      stepUp: async () => { throw new ApprovalStepUpCancelled(); },
    }).catch((cause: unknown) => cause);
    expect(isPasskeyApprovalRefusal(closed)).toBe(false);
  });

  test('throws PasskeyPromptError when user cancels with NotAllowedError or AbortError', async () => {
    await expect(resolveApprovalPasskey(WITH_STEP_UP, {
      passkeysSupported: true,
      answer: async () => {
        throw new PasskeyPromptError(Object.assign(new Error('cancelled'), { name: 'NotAllowedError' }));
      },
      stepUp: async () => 'never',
    })).rejects.toBeInstanceOf(PasskeyPromptError);

    await expect(resolveApprovalPasskey(REQUIRED, {
      passkeysSupported: true,
      answer: async () => {
        throw new PasskeyPromptError(Object.assign(new Error('aborted'), { name: 'AbortError' }));
      },
    })).rejects.toBeInstanceOf(PasskeyPromptError);
  });
});

describe('approvalNeedsPasskeyPrompt', () => {
  test('only a required offer without a session skip, in a window with passkeys, needs the prompt', () => {
    expect(approvalNeedsPasskeyPrompt(REQUIRED, true)).toBe(true);
    expect(approvalNeedsPasskeyPrompt(REQUIRED, false)).toBe(false);
    expect(approvalNeedsPasskeyPrompt({ required: false } as ApprovalPasskeyNeed, true)).toBe(false);
    expect(approvalNeedsPasskeyPrompt(null, true)).toBe(false);
    expect(approvalNeedsPasskeyPrompt({
      ...REQUIRED,
      sessionTrust: { id: 't', callerLabel: 'App', idleExpiresAt: 'x', absoluteExpiresAt: 'y' },
    } as unknown as ApprovalPasskeyNeed, true)).toBe(false);
  });
});

describe('passkeyPromptFailureKind', () => {
  const context = { activationAtPrompt: true, activationAtError: true, iosInAppBrowser: false };
  test('a window that cannot show the passkey prompt is blocked, not a cancelled prompt', () => {
    const notSupported = Object.assign(new Error('not supported'), { name: 'NotSupportedError' });
    expect(passkeyPromptFailureKind(notSupported, context)).toBe('blocked');
    expect(passkeyPromptFailureKind(new PasskeyPromptError(notSupported), context)).toBe('blocked');
    expect(passkeyPromptFailureKind(Object.assign(new Error('x'), { name: 'SecurityError' }), context)).toBe('blocked');
    expect(passkeyPromptFailureKind(Object.assign(new Error('x'), { name: 'NotAllowedError' }), context)).toBe('cancelled');
  });
});
