// TC-4605: the versioned biometric consent copy. Each published version keeps its exact text, so a receipt for
// an earlier release can still be checked against the copy that person saw. Publishing a new version is a
// reviewed change: append it here; the last entry is the current one. Never edit a published entry's text.
// Details: TC-4605
import { createHash } from 'node:crypto';

export type BiometricConsentCopy = {
  /** The policy version a release is recorded against: the version on the published Biometrics policy (TC-4604). */
  policyVersion: string;
  /** Where the full published policy lives. `BIOMETRICS_POLICY_URL` overrides it (see `biometricPolicyUrl`). */
  policyUrl: string;
  /** The exact text shown before a release. Its SHA-256 is the `copySha256` a release must echo. */
  text: string;
};

/** The published Biometric Information Privacy Policy (TC-4604). */
export const DEFAULT_BIOMETRICS_POLICY_URL = 'https://tinycloud.xyz/biometrics';

const PUBLISHED: readonly BiometricConsentCopy[] = [
  {
    policyVersion: '2026-12-v1',
    policyUrl: DEFAULT_BIOMETRICS_POLICY_URL,
    text: [
      'Voice recognition consent and written release',
      '',
      'Voice recognition is optional and off until you turn it on.',
      '',
      'What we create: a voiceprint, a mathematical identifier made from a live sample of your own speech. It is',
      'not a recording. We use it only for the voice recognition and speaker labeling you authorize: recognizing',
      'your own voice and labeling what you said, or, if you choose, letting an app or person you name ask whether',
      'a speaker matches your voice. They receive match results only, never your voiceprint.',
      '',
      'Your recording: the raw enrollment audio is deleted immediately after your voiceprint is extracted from it.',
      '',
      'Where it is kept: encrypted in your :biometrics space, either on TinyCloud\'s confidential-compute nodes',
      '(attested trusted execution environments) or on your device, as shown on this screen.',
      '',
      'What we never do: your voiceprint is never sold, leased, traded or otherwise profited from, and never used to',
      'train shared AI models. It is never shared with any app or party without your separate, explicit',
      'authorization.',
      '',
      'You don\'t need it: manual speaker labels, display names from the meeting platform and calendar attendee',
      'hints keep working, with no loss of features or quality and no penalty if you say no.',
      '',
      'When it is deleted: at the earliest of (1) right away when you withdraw consent or delete it in your OpenKey',
      'Settings; (2) 30 days after the purpose you agreed to ends; (3) after 12 months without use, and never more',
      'than 24 months after it was last used; or (4) within 45 days of our annual review finding it is no longer',
      'necessary.',
      '',
      'By agreeing, you confirm that you are 18 or older, and you give your explicit electronic consent, as your',
      'written release, to the collection, storage and use of your voiceprint as described here and in the',
      'Biometric Information Privacy Policy.',
    ].join('\n'),
  },
  {
    policyVersion: '2026-12-v2',
    policyUrl: DEFAULT_BIOMETRICS_POLICY_URL,
    text: [
      'Voice recognition consent and written release',
      '',
      'Voice recognition is optional and off until you turn it on.',
      '',
      'What is made: a voiceprint, a list of numbers made from a short sample of your own speech. It is not a',
      'recording. We use it only for the voice recognition and speaker labeling you authorize: recognizing your own',
      'voice and labeling what you said, or, if you choose, letting an app or person you name ask whether a speaker',
      'matches your voice. They get a yes or no answer; we never give them your voiceprint.',
      '',
      'How it is made: the site you are using makes your voiceprint on your device, in your browser. OpenKey',
      'receives only a voiceprint, never audio.',
      '',
      'Where it is kept: encrypted in your :biometrics space, on the storage node shown on this screen.',
      '',
      'What we never do: your voiceprint is never sold, leased, traded or otherwise profited from, and never used to',
      'train shared AI models. It is never shared with any app or party without your separate, explicit',
      'authorization.',
      '',
      'You don\'t need it: manual speaker labels, display names from the meeting platform and calendar attendee',
      'hints keep working, with no loss of features or quality and no penalty if you say no.',
      '',
      'When it is deleted: at the earliest of (1) right away when you withdraw consent or delete it in your OpenKey',
      'Settings; (2) 30 days after the purpose you agreed to ends; (3) after 12 months without use, and never more',
      'than 24 months after it was last used; or (4) within 45 days of our annual review finding it is no longer',
      'necessary.',
      '',
      'By agreeing, you confirm that you are 18 or older, and you give your explicit electronic consent, as your',
      'written release, to the collection, storage and use of your voiceprint as described here and in the',
      'Biometric Information Privacy Policy.',
    ].join('\n'),
  },
  {
    policyVersion: '2026-12-v3',
    policyUrl: DEFAULT_BIOMETRICS_POLICY_URL,
    text: [
      'Voice recognition consent and written release',
      '',
      'Voice recognition is optional and off until you turn it on.',
      '',
      'What is made: a voiceprint, a list of numbers made from a short sample of your own speech. It is not a',
      'recording. We use it only for the voice recognition and speaker labeling you authorize: recognizing your own',
      'voice and labeling what you said, or, if you choose, letting an app or person you name ask whether a speaker',
      'matches your voice. They get a yes or no answer; we never give them your voiceprint.',
      '',
      'How it is made: the site you are using makes your voiceprint on your device, in your browser. TinyCloud',
      'receives only a voiceprint, never audio.',
      '',
      'Where it is kept: encrypted in your :biometrics space, on the storage node shown on this screen.',
      '',
      'What we never do: your voiceprint is never sold, leased, traded or otherwise profited from, and never used to',
      'train shared AI models. It is never shared with any app or party without your separate, explicit',
      'authorization.',
      '',
      'You don\'t need it: manual speaker labels, display names from the meeting platform and calendar attendee',
      'hints keep working, with no loss of features or quality and no penalty if you say no.',
      '',
      'When it is deleted: at the earliest of (1) right away when you withdraw consent or delete it in your OpenKey',
      'Settings; (2) 30 days after the purpose you agreed to ends; (3) after 12 months without use, and never more',
      'than 24 months after it was last used; or (4) within 45 days of our annual review finding it is no longer',
      'necessary.',
      '',
      'By agreeing, you confirm that you are 18 or older, and you give your explicit electronic consent, as your',
      'written release, to the collection, storage and use of your voiceprint as described here and in the',
      'Biometric Information Privacy Policy.',
    ].join('\n'),
  },
];

export type PublishedBiometricConsentCopy = BiometricConsentCopy & { copySha256: string };

export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

const VERSIONS: ReadonlyMap<string, PublishedBiometricConsentCopy> = new Map(
  PUBLISHED.map((copy) => [copy.policyVersion, { ...copy, copySha256: sha256Hex(copy.text) }]),
);

/** The copy shown for new releases. */
export function currentBiometricConsentCopy(): PublishedBiometricConsentCopy {
  return [...VERSIONS.values()].at(-1)!;
}

/** A published version of the copy, or null when the version was never published. */
export function biometricConsentCopy(policyVersion: string): PublishedBiometricConsentCopy | null {
  return VERSIONS.get(policyVersion) ?? null;
}

/**
 * The full policy URL: `BIOMETRICS_POLICY_URL` when an operator sets it (an absolute https URL), otherwise the
 * URL recorded with the copy, the published TinyCloud policy.
 */
export function biometricPolicyUrl(copy: BiometricConsentCopy, env: Record<string, string | undefined> = process.env): string {
  const override = env.BIOMETRICS_POLICY_URL?.trim();
  return override && /^https:\/\/\S+$/.test(override) ? override : copy.policyUrl;
}
