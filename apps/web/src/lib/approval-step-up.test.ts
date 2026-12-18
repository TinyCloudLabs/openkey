// @ts-expect-error bun:test is a runtime-only module; svelte-check doesn't ship types
import { describe, expect, test } from 'bun:test';
import { get } from 'svelte/store';
import type { ApprovalPasskeyNeed, ApprovalStepUpDescriptor, RequiredApprovalPasskeyNeed } from './approval-passkey';
import {
  ApprovalStepUpCancelled,
  ApprovalStepUpExpired,
  approvalStepUpCopy,
  approvalStepUpRequest,
  clearStoredApprovalLink,
  emailStepUpErrorMessage,
  initialStepUpView,
  isStepUpChallengeExpired,
  offerSessionTrust,
  parseApprovalLinkFragment,
  qrStatusText,
  readStoredApprovalLink,
  requestApprovalStepUp,
  sanitizeApprovalCode,
  secondsLeft,
  sessionSkipOffered,
  storeApprovalLink,
} from './approval-step-up';

const STEP_UP: ApprovalStepUpDescriptor = {
  methods: ['email', 'qr_passkey'],
  sessionSkipEligible: true,
  callerLabel: 'Example Desktop',
  managedSigning: false,
};

const need = (challengeToken: string) =>
  ({ required: true, challengeToken, options: { challenge: 'abc' }, stepUp: STEP_UP }) as unknown as
    RequiredApprovalPasskeyNeed & { stepUp: ApprovalStepUpDescriptor };

const ID = 'A'.repeat(21) + '_';
const SECRET = 'b'.repeat(42) + '-';

function memoryStorage() {
  const items = new Map<string, string>();
  return {
    items,
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => { items.set(key, value); },
    removeItem: (key: string) => { items.delete(key); },
  };
}

describe('requestApprovalStepUp', () => {
  test('opens the dialog request and resolves with the confirmed step-up id', async () => {
    const pending = requestApprovalStepUp(need('tok-1'));
    const open = get(approvalStepUpRequest);
    expect(open?.challengeToken).toBe('tok-1');
    expect(open?.stepUp).toEqual(STEP_UP);
    open!.resolve('step-up-1');
    await expect(pending).resolves.toBe('step-up-1');
    expect(get(approvalStepUpRequest)).toBeNull();
  });

  test('closing the dialog rejects with ApprovalStepUpCancelled', async () => {
    const pending = requestApprovalStepUp(need('tok-2'));
    get(approvalStepUpRequest)!.cancel();
    await expect(pending).rejects.toBeInstanceOf(ApprovalStepUpCancelled);
    expect(get(approvalStepUpRequest)).toBeNull();
  });

  test('an expired challenge rejects with ApprovalStepUpExpired, typed step_up_challenge_expired', async () => {
    const pending = requestApprovalStepUp(need('tok-6'));
    get(approvalStepUpRequest)!.expire();
    await expect(pending).rejects.toBeInstanceOf(ApprovalStepUpExpired);
    await expect(pending).rejects.toMatchObject({ code: 'step_up_challenge_expired' });
    expect(get(approvalStepUpRequest)).toBeNull();
  });

  test('isStepUpChallengeExpired reads the API code', () => {
    expect(isStepUpChallengeExpired(Object.assign(new Error('expired'), { code: 'step_up_challenge_expired', status: 410 }))).toBe(true);
    expect(isStepUpChallengeExpired(Object.assign(new Error('gone'), { code: 'step_up_expired', status: 410 }))).toBe(false);
    expect(isStepUpChallengeExpired(null)).toBe(false);
  });

  test('a newer request replaces an open one, which is cancelled', async () => {
    const first = requestApprovalStepUp(need('tok-3'));
    const firstRequest = get(approvalStepUpRequest)!;
    const second = requestApprovalStepUp(need('tok-4'));
    await expect(first).rejects.toBeInstanceOf(ApprovalStepUpCancelled);
    const open = get(approvalStepUpRequest)!;
    expect(open.challengeToken).toBe('tok-4');
    // The old request settles once: a late answer from it does nothing.
    firstRequest.resolve('late');
    expect(get(approvalStepUpRequest)?.challengeToken).toBe('tok-4');
    open.resolve('step-up-4');
    await expect(second).resolves.toBe('step-up-4');
  });

  test('settles once', async () => {
    const pending = requestApprovalStepUp(need('tok-5'));
    const open = get(approvalStepUpRequest)!;
    open.resolve('step-up-5');
    open.cancel();
    open.resolve('again');
    await expect(pending).resolves.toBe('step-up-5');
  });
});

describe('dialog helpers', () => {
  test('initialStepUpView opens the chooser only when both ways are offered', () => {
    expect(initialStepUpView(['email', 'qr_passkey'])).toBe('chooser');
    expect(initialStepUpView(['email'])).toBe('email');
    expect(initialStepUpView(['qr_passkey'])).toBe('qr');
  });

  test('sessionSkipOffered needs an eligible request and an app name', () => {
    expect(sessionSkipOffered(STEP_UP)).toBe(true);
    expect(sessionSkipOffered({ ...STEP_UP, sessionSkipEligible: false })).toBe(false);
    expect(sessionSkipOffered({ ...STEP_UP, callerLabel: null })).toBe(false);
  });

  test('sanitizeApprovalCode keeps at most six digits from typed or pasted text', () => {
    expect(sanitizeApprovalCode('123 456')).toBe('123456');
    expect(sanitizeApprovalCode('123-456')).toBe('123456');
    expect(sanitizeApprovalCode(' 12a3456789')).toBe('123456');
    expect(sanitizeApprovalCode('')).toBe('');
  });

  test('secondsLeft counts down to zero and never below', () => {
    const now = Date.parse('2026-12-18T10:00:00.000Z');
    expect(secondsLeft('2026-12-18T10:01:00.000Z', now)).toBe(60);
    expect(secondsLeft('2026-12-18T10:00:00.500Z', now)).toBe(1);
    expect(secondsLeft('2026-12-18T09:59:00.000Z', now)).toBe(0);
    expect(secondsLeft(null, now)).toBe(0);
    expect(secondsLeft('not a date', now)).toBe(0);
  });

  test('qrStatusText shows the countdown only in the last minute', () => {
    expect(qrStatusText('pending', 120)).toBe('Waiting for your phone...');
    expect(qrStatusText('pending', 42)).toBe('Waiting for your phone... Expires in 42s.');
    expect(qrStatusText('opened', 100)).toBe('Phone connected. Confirm with your passkey on your phone.');
    expect(qrStatusText('verified', 100)).toBe('Confirmed. Finishing up...');
    expect(qrStatusText('expired', 0)).toBeNull();
    expect(qrStatusText('declined', 0)).toBeNull();
  });

  test('the email view has a line for while the code is on its way, and the expired view a Close', () => {
    expect(approvalStepUpCopy.emailSending).toBe('Sending a 6-digit code...');
    expect(approvalStepUpCopy.close).toBe('Close');
  });

  test('emailStepUpErrorMessage names what went wrong', () => {
    expect(emailStepUpErrorMessage({ code: 'step_up_code_attempts' }, true, false))
      .toBe('Too many wrong codes. Send a new code or approve with your phone.');
    expect(emailStepUpErrorMessage({ code: 'step_up_code_attempts' }, false, false))
      .toBe('Too many wrong codes. Send a new code.');
    expect(emailStepUpErrorMessage({ code: 'step_up_rate_limited', status: 429 }, true, true)).toBe(approvalStepUpCopy.rateLimited);
    expect(emailStepUpErrorMessage({ status: 429 }, true, true)).toBe(approvalStepUpCopy.rateLimited);
    expect(emailStepUpErrorMessage({ code: 'step_up_challenge_expired' }, true, true)).toBe(approvalStepUpCopy.requestExpired);
    expect(emailStepUpErrorMessage({ status: 503 }, true, true)).toBe(approvalStepUpCopy.sendFailed);
    expect(emailStepUpErrorMessage({ code: 'step_up_code_invalid', status: 400 }, true, false)).toBe(approvalStepUpCopy.codeInvalid);
  });

  test('copy names the app when there is one', () => {
    expect(approvalStepUpCopy.skipLabel('Example Desktop')).toBe("Don't ask again for Example Desktop this session");
    expect(approvalStepUpCopy.emailSubtitle('a•••@example.com', 'Example Desktop'))
      .toBe('We sent a 6-digit code to a•••@example.com to confirm this request for Example Desktop.');
    expect(approvalStepUpCopy.qrTitle(true)).toBe('Confirm signing with your phone');
    expect(approvalStepUpCopy.qrTitle(false)).toBe('Approve with your phone');
  });

  test('offerSessionTrust reads the skip only from a required offer', () => {
    const trust = { id: 'trust-1', callerLabel: 'Example Desktop', idleExpiresAt: 'x', absoluteExpiresAt: 'y' };
    expect(offerSessionTrust({ required: true, challengeToken: 't', options: {}, sessionTrust: trust } as unknown as ApprovalPasskeyNeed))
      .toEqual(trust);
    expect(offerSessionTrust({ required: false } as ApprovalPasskeyNeed)).toBeNull();
    expect(offerSessionTrust(null)).toBeNull();
  });
});

describe('confirmation link', () => {
  test('parseApprovalLinkFragment reads the id and secret', () => {
    expect(parseApprovalLinkFragment(`#${ID}.${SECRET}`)).toEqual({ id: ID, secret: SECRET });
    expect(parseApprovalLinkFragment(`${ID}.${SECRET}`)).toEqual({ id: ID, secret: SECRET });
  });

  test('parseApprovalLinkFragment refuses anything else', () => {
    expect(parseApprovalLinkFragment('')).toBeNull();
    expect(parseApprovalLinkFragment(null)).toBeNull();
    expect(parseApprovalLinkFragment(`#${ID}${SECRET}`)).toBeNull();
    expect(parseApprovalLinkFragment(`#${ID.slice(1)}.${SECRET}`)).toBeNull();
    expect(parseApprovalLinkFragment(`#${ID}.${SECRET}x`)).toBeNull();
    expect(parseApprovalLinkFragment(`#${ID}.${SECRET.slice(1)}=`)).toBeNull();
  });

  test('a stored link is read back until it is cleared', () => {
    const storage = memoryStorage();
    const now = 1_000_000;
    expect(storeApprovalLink(storage, { id: ID, secret: SECRET }, now)).toBe(true);
    expect(readStoredApprovalLink(storage, now + 60_000)).toEqual({ id: ID, secret: SECRET });
    clearStoredApprovalLink(storage);
    expect(readStoredApprovalLink(storage, now + 60_000)).toBeNull();
  });

  test('a stored link older than fifteen minutes is dropped', () => {
    const storage = memoryStorage();
    const now = 1_000_000;
    storeApprovalLink(storage, { id: ID, secret: SECRET }, now);
    expect(readStoredApprovalLink(storage, now + 15 * 60 * 1000)).toBeNull();
    expect(storage.items.size).toBe(0);
  });

  test('a malformed stored entry is dropped', () => {
    const storage = memoryStorage();
    storage.setItem('openkey:approve-link', JSON.stringify({ id: 'short', secret: SECRET, expiresAt: Date.now() + 60_000 }));
    expect(readStoredApprovalLink(storage)).toBeNull();
    expect(storage.items.size).toBe(0);
    storage.setItem('openkey:approve-link', '{not json');
    expect(readStoredApprovalLink(storage)).toBeNull();
  });

  test('works without storage', () => {
    expect(storeApprovalLink(null, { id: ID, secret: SECRET })).toBe(false);
    expect(readStoredApprovalLink(undefined)).toBeNull();
    clearStoredApprovalLink(null);
  });
});
