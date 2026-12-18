// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { afterEach, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebAuthnError } from '@simplewebauthn/browser';
import {
  APPROVAL_PASSKEY_OFFER_MAX_AGE_MS,
  PasskeyPromptError,
  approvalPasskeyOfferFresh,
  approvalPasskeyOfferStale,
  passkeyApprovalCopy,
  passkeyApprovalSettingError,
  passkeyPromptCopy,
  passkeyPromptFailureKind,
  passkeyPromptFailureMessage,
  passkeyRoleCopy,
  passkeyRoleLabel,
  tapStillCounts,
} from './approval-passkey';

const named = (name: string) => Object.assign(new Error(name), { name });
const plain = { activationAtPrompt: true, activationAtError: true, iosInAppBrowser: false };
const RAW_NAMES = /NotAllowedError|SecurityError|AbortError|allowCredentials|WebAuthn|userVerification/;

describe('passkeyPromptFailureKind', () => {
  test('a refusal after the tap stopped counting asks for one more tap', () => {
    expect(passkeyPromptFailureKind(named('NotAllowedError'), {
      activationAtPrompt: false, activationAtError: false, iosInAppBrowser: false,
    })).toBe('needs-tap');
  });

  test('a refusal while the tap still counted, or where the browser cannot say, reads as a dismissed prompt', () => {
    expect(passkeyPromptFailureKind(named('NotAllowedError'), plain)).toBe('cancelled');
    expect(passkeyPromptFailureKind(named('NotAllowedError'), {
      activationAtPrompt: false, activationAtError: true, iosInAppBrowser: false,
    })).toBe('cancelled');
    expect(passkeyPromptFailureKind(named('NotAllowedError'), {
      activationAtPrompt: null, activationAtError: null, iosInAppBrowser: false,
    })).toBe('cancelled');
  });

  test('a timeout or cancel reads as a dismissed prompt', () => {
    expect(passkeyPromptFailureKind(named('AbortError'), plain)).toBe('cancelled');
    expect(passkeyPromptFailureKind(named('NotAllowedError'), plain)).toBe('cancelled');
  });

  test('a page the browser will not use a passkey on gets its own guidance, also through the library wrapper', () => {
    expect(passkeyPromptFailureKind(named('SecurityError'), plain)).toBe('blocked');
    const wrapped = new WebAuthnError({ message: 'blocked', code: 'ERROR_INVALID_DOMAIN', cause: named('SecurityError') });
    expect(passkeyPromptFailureKind(wrapped, plain)).toBe('blocked');
  });

  test("an app's built-in browser on iOS suggests Safari", () => {
    expect(passkeyPromptFailureKind(named('NotAllowedError'), { ...plain, iosInAppBrowser: true })).toBe('in-app-browser');
  });
});

describe('passkey prompt words', () => {
  test('each kind of failure has plain words and none name a browser error', () => {
    expect(passkeyPromptFailureMessage('needs-tap')).toBe(passkeyPromptCopy.needsTap);
    expect(passkeyPromptFailureMessage('in-app-browser')).toBe(passkeyPromptCopy.inAppBrowser);
    expect(passkeyPromptFailureMessage('blocked')).toBe(passkeyPromptCopy.blocked);
    expect(passkeyPromptFailureMessage('cancelled')).toBe(passkeyApprovalCopy.cancelled);
    const allCopy = [
      ...Object.values(passkeyPromptCopy),
      ...Object.values(passkeyRoleCopy),
      passkeyApprovalCopy.needsPasskey,
      passkeyApprovalCopy.needsApprovingPasskey,
    ];
    for (const words of allCopy) {
      expect(words).not.toMatch(RAW_NAMES);
      expect(words).not.toContain('’');
    }
    expect(passkeyRoleCopy.signsInOnlyNoApproverHelp).toBe(
      "A passkey that signs in only can't confirm approvals. Tap Add Passkey and confirm with an email code to add one that can.",
    );
    expect(passkeyApprovalCopy.needsApprovingPasskey).toBe('Add a passkey that can approve to use this.');
    expect(passkeyPromptCopy.copyLinkFailed).toBe("Couldn't copy automatically. Copy the link from the address bar above.");
  });

  test('a failed prompt carries its kind and words', () => {
    const failure = new PasskeyPromptError(named('NotAllowedError'), 'needs-tap');
    expect(failure.kind).toBe('needs-tap');
    expect(failure.message).toBe(passkeyPromptCopy.needsTap);
    expect(new PasskeyPromptError(named('AbortError')).message).toBe(passkeyApprovalCopy.cancelled);
  });

  test('Settings shows the words of a failed prompt, and its own line for a passkey that signs in only', () => {
    expect(passkeyApprovalSettingError(new PasskeyPromptError(named('SecurityError'), 'blocked'))).toBe(passkeyPromptCopy.blocked);
    expect(passkeyApprovalSettingError({ code: 'passkey_not_step_up_capable', message: 'from the API' }))
      .toBe(passkeyRoleCopy.signsInOnlyRefusalHere);
    expect(passkeyApprovalSettingError({ code: 'passkey_approval_invalid', message: 'from the API' }))
      .toBe(passkeyApprovalCopy.cancelled);
  });

  test('the words for a passkey that signs in only match the API', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const api = readFileSync(join(here, '../../../api/src/services/approval-passkey.ts'), 'utf8');
    expect(api).toContain(JSON.stringify(passkeyRoleCopy.signsInOnlyRefusal));
  });
});

describe('passkeyRoleLabel', () => {
  const passkeys = [{ id: 'a', countsForStepUp: true }, { id: 'b', countsForStepUp: false }];

  test('labels a passkey by whether it can confirm approvals', () => {
    expect(passkeyRoleLabel('a', passkeys)).toBe(passkeyRoleCopy.approves);
    expect(passkeyRoleLabel('b', passkeys)).toBe(passkeyRoleCopy.signsInOnly);
  });

  test('says nothing about a passkey it was not told about', () => {
    expect(passkeyRoleLabel('c', passkeys)).toBeNull();
    expect(passkeyRoleLabel('a', undefined)).toBeNull();
  });
});

describe('approvalPasskeyOfferFresh', () => {
  const now = 1_000_000_000;

  test('trusts an offer younger than the limit', () => {
    expect(approvalPasskeyOfferFresh(now, now)).toBe(true);
    expect(approvalPasskeyOfferFresh(now - APPROVAL_PASSKEY_OFFER_MAX_AGE_MS + 1, now)).toBe(true);
  });

  test('fetches again for an old, future-dated or missing offer', () => {
    expect(approvalPasskeyOfferFresh(now - APPROVAL_PASSKEY_OFFER_MAX_AGE_MS, now)).toBe(false);
    expect(approvalPasskeyOfferFresh(now + 1, now)).toBe(false);
    expect(approvalPasskeyOfferFresh(null, now)).toBe(false);
    expect(approvalPasskeyOfferFresh(undefined, now)).toBe(false);
    expect(approvalPasskeyOfferFresh(Number.NaN, now)).toBe(false);
  });

  test('an old offer that asks is fetched again, also when the step-up dialog will answer it', () => {
    const old = now - APPROVAL_PASSKEY_OFFER_MAX_AGE_MS;
    const required = { required: true, challengeToken: 't', options: { challenge: 'c' } } as never;
    const withStepUp = { ...(required as object), stepUp: { methods: ['email'], sessionSkipEligible: false, callerLabel: null, managedSigning: false } } as never;
    expect(approvalPasskeyOfferStale(required, old, now)).toBe(true);
    expect(approvalPasskeyOfferStale(withStepUp, old, now)).toBe(true);
    expect(approvalPasskeyOfferStale(required, now, now)).toBe(false);
    // Nothing to answer: no passkey asked, or this session skips checks for the app.
    expect(approvalPasskeyOfferStale({ required: false }, old, now)).toBe(false);
    expect(approvalPasskeyOfferStale({ ...(required as object), sessionTrust: { id: 'x', callerLabel: 'A', idleExpiresAt: '', absoluteExpiresAt: '' } } as never, old, now)).toBe(false);
    expect(approvalPasskeyOfferStale(null, old, now)).toBe(false);
  });

  test('the delegate page fetches a stale offer again whichever way it is answered', () => {
    const page = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../routes/delegate/+page.svelte'), 'utf8');
    expect(page).toContain('approvalPasskeyOfferStale(passkeyNeed, passkeyNeedFetchedAt)');
  });

  test('stays inside the five minutes the API keeps a challenge', () => {
    expect(APPROVAL_PASSKEY_OFFER_MAX_AGE_MS).toBeLessThan(5 * 60 * 1000);
  });
});

describe('tapStillCounts', () => {
  const nav = globalThis.navigator as Navigator & { userActivation?: unknown };
  const had = Object.getOwnPropertyDescriptor(nav, 'userActivation');
  const setActivation = (value: unknown) => {
    Object.defineProperty(nav, 'userActivation', { value, configurable: true });
  };

  afterEach(() => {
    if (had) Object.defineProperty(nav, 'userActivation', had);
    else delete (nav as { userActivation?: unknown }).userActivation;
  });

  test('is true only while the browser says the tap is active', () => {
    setActivation({ isActive: true });
    expect(tapStillCounts()).toBe(true);
    setActivation({ isActive: false });
    expect(tapStillCounts()).toBe(false);
  });

  test('is false where the browser cannot say', () => {
    setActivation(undefined);
    expect(tapStillCounts()).toBe(false);
  });
});
