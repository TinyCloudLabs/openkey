// Settings -> Biometrics (TC-4608): the client for /api/biometrics/manage and the page copy. Every request is
// cookie-only. The API returns metadata only (model, processing surface, timestamps); nothing here handles a
// voiceprint itself.
// Details: TC-4608
import type { BiometricFamily } from './biometrics-consent-link';

export const BIOMETRICS_SETTINGS_PATH = '/dashboard/settings/biometrics';

type Fetch = typeof fetch;

export interface BiometricsLedgerEntry {
  id: string;
  eventType: string;
  purpose: string;
  processingSurface: string;
  modelId: string | null;
  requesterDid: string | null;
  requesterName: string | null;
  requesterLegalEntity: string | null;
  delegationCid: string | null;
  family?: BiometricFamily;
  signatureMethod: string;
  policyVersion: string;
  expiresAt: string | null;
  createdAt: string;
}

export interface BiometricsVoiceprintMetadata {
  releaseId: string;
  biometricType: string;
  modelId: string | null;
  processingSurface: string;
  purpose: string;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  channelType: string | null;
}

export interface BiometricsDelegation {
  delegationCid: string;
  recordId: string;
  requesterDid: string | null;
  requesterName: string | null;
  requesterLegalEntity: string | null;
  family?: BiometricFamily;
  purpose: string;
  processingSurface: string;
  grantedAt: string;
  expiresAt: string | null;
  webhookRegistered: boolean;
}

export type VoiceprintStatus = 'active' | 'withdrawn' | 'expired' | 'deleted' | 'none';

export interface BiometricsOverview {
  enabled: boolean;
  hasHistory: boolean;
  status: {
    voiceprint: VoiceprintStatus;
    hasActiveRelease: boolean;
    activeReleaseAt: string | null;
    withdrawnAt: string | null;
    purgedAt: string | null;
    templateStored: boolean;
    /** What is stored is not a voiceprint OpenKey uses: the person records again, or deletes it. */
    recordAgain?: boolean;
    lastEventType: string | null;
    activeDelegationCount: number;
  };
  voiceprintMetadata: BiometricsVoiceprintMetadata | null;
  delegations: BiometricsDelegation[];
  activityLog: BiometricsLedgerEntry[];
  receipts: Array<{ id: string; eventType: string; createdAt: string; url: string }>;
}

export interface WebhookReport {
  webhookId: string;
  delegationCid: string;
  delivered: boolean;
  attempts: number;
  statusCode: number | null;
}

export class BiometricsSettingsError extends Error {
  constructor(message: string, readonly code: string | null, readonly status: number) {
    super(message);
    this.name = 'BiometricsSettingsError';
  }
}

/** Whether Settings shows the Biometrics entry: the feature is on, or the account has any biometric history. */
export function showsBiometricsEntry(overview: Pick<BiometricsOverview, 'enabled' | 'hasHistory'> | null): boolean {
  return overview !== null && (overview.enabled === true || overview.hasHistory === true);
}

async function errorCode(response: Response): Promise<string | null> {
  const body = await response.json().catch(() => null) as { error?: unknown } | null;
  return typeof body?.error === 'string' ? body.error : null;
}

export async function loadBiometricsOverview(apiBase: string, fetchImpl: Fetch = fetch): Promise<BiometricsOverview> {
  const response = await fetchImpl(`${apiBase}/api/biometrics/manage/overview`, {
    credentials: 'include', headers: { Accept: 'application/json' },
  });
  if (!response.ok) throw new BiometricsSettingsError(biometricsCopy.loadFailed, await errorCode(response), response.status);
  return await response.json() as BiometricsOverview;
}

function post(apiBase: string, path: string, fetchImpl: Fetch) {
  return fetchImpl(`${apiBase}${path}`, {
    method: 'POST',
    credentials: 'include',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: '{}',
  });
}

export async function revokeBiometricDelegation(
  apiBase: string,
  delegationCid: string,
  fetchImpl: Fetch = fetch,
): Promise<{ overview: BiometricsOverview; webhooks: WebhookReport[] }> {
  const response = await post(apiBase, `/api/biometrics/manage/delegations/${encodeURIComponent(delegationCid)}/revoke`, fetchImpl);
  if (!response.ok) {
    const code = await errorCode(response);
    const message = code === 'not_active' || code === 'not_found'
      ? biometricsCopy.revokeGone
      : code === 'node_revocation_failed' ? biometricsCopy.nodeRevocationFailed : biometricsCopy.revokeFailed;
    throw new BiometricsSettingsError(message, code, response.status);
  }
  const body = await response.json() as { overview: BiometricsOverview; webhooks: WebhookReport[] };
  return { overview: body.overview, webhooks: body.webhooks ?? [] };
}

export type DeleteVoiceprintResult =
  | { purged: true; overview: BiometricsOverview; webhooks: WebhookReport[] }
  | { purged: false; overview: BiometricsOverview | null; webhooks: WebhookReport[] };

/** A 503 `template_purge_failed` still revoked and withdrew; the result says erasure is pending, and retrying is safe. */
export async function deleteVoiceprint(apiBase: string, fetchImpl: Fetch = fetch): Promise<DeleteVoiceprintResult> {
  const response = await post(apiBase, '/api/biometrics/manage/delete-voiceprint', fetchImpl);
  const body = await response.json().catch(() => null) as
    | { error?: string; overview?: BiometricsOverview; webhooks?: WebhookReport[] }
    | null;
  if (response.ok && body?.overview) return { purged: true, overview: body.overview, webhooks: body.webhooks ?? [] };
  if (response.status === 503 && body?.error === 'template_purge_failed') {
    return { purged: false, overview: body.overview ?? null, webhooks: body.webhooks ?? [] };
  }
  if (body?.error === 'no_active_biometric_template') {
    throw new BiometricsSettingsError(biometricsCopy.nothingToDelete, body.error, response.status);
  }
  if (body?.error === 'node_revocation_failed') {
    throw new BiometricsSettingsError(biometricsCopy.nodeRevocationFailed, body.error, response.status);
  }
  throw new BiometricsSettingsError(biometricsCopy.deleteFailed, body?.error ?? null, response.status);
}

/** Fetches a receipt with the session cookie and saves it as a JSON file. */
export async function downloadBiometricReceipt(apiBase: string, recordId: string, fetchImpl: Fetch = fetch): Promise<void> {
  const response = await fetchImpl(`${apiBase}/api/biometrics/receipt/${encodeURIComponent(recordId)}`, {
    credentials: 'include', headers: { Accept: 'application/json' },
  });
  if (!response.ok) throw new BiometricsSettingsError(biometricsCopy.receiptFailed, await errorCode(response), response.status);
  const blob = new Blob([await response.text()], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = `openkey-biometric-consent-${recordId}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1_000);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Copy
// ---------------------------------------------------------------------------------------------------------------

const EVENT_LABELS: Record<string, string> = {
  release_granted: 'Consent given',
  template_stored: 'Voiceprint saved',
  delegation_granted: 'Access granted',
  delegation_revoked: 'Access revoked',
  consent_withdrawn: 'Consent withdrawn',
  template_purged: 'Voiceprint deleted',
  template_store_failed: 'Voiceprint not saved',
};

const PURPOSE_LABELS: Record<string, string> = {
  voiceprint_self: 'Recognising you',
  voiceprint_peer_match: 'Matching for another person',
  voiceprint_app_match: 'Matching for an app',
  voiceprint_app_enroll: 'Enrolling and matching for an app',
};

const SURFACE_LABELS: Record<string, string> = {
  attested_tee: 'TinyCloud confidential compute',
  on_device: 'On your device',
};

const STATUS_LABELS: Record<VoiceprintStatus, string> = {
  active: 'Active',
  withdrawn: 'Consent withdrawn',
  expired: 'Consent expired',
  deleted: 'Deleted',
  none: 'No voiceprint',
};

export const biometricsCopy = {
  entryTitle: 'Biometrics',
  entryBody: 'See your voiceprint, the apps that can match against it, and your consent records. Revoke access or delete your voiceprint at any time.',
  entryAction: 'Manage biometrics',
  title: 'Biometrics',
  intro: 'Your voiceprint, who can match against it, and every consent record. Only details about the voiceprint are shown here, never the voiceprint itself.',
  back: 'Back to Settings',
  loadFailed: 'Could not load your biometric settings. Try again.',
  voiceprintHeading: 'Voiceprint',
  noVoiceprint: 'No voiceprint is stored for this account.',
  notInUse: 'Not in use',
  recordAgainDark: 'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below.',
  /** The site's name, a link, goes between the two. */
  recordAgain: [
    'An earlier or unfinished voiceprint may still be stored for this account, and is not in use. You can delete it below. To use voice matching again, record your voice at ',
    '.',
  ],
  recordSite: { label: 'voiceprints.tinycloud.xyz', href: 'https://voiceprints.tinycloud.xyz' },
  voiceprintDetailsUnavailable: 'Voiceprint details aren’t available for this account.',
  voiceprintDetailsUnavailableWithDelete: 'Voiceprint details aren’t available for this account. You can use Delete my voiceprint below.',
  voiceprintDeletePending: 'Deletion is still pending. Try Delete my voiceprint below to complete it.',
  model: 'Model',
  processing: 'Processed by',
  purpose: 'Purpose',
  enrolled: 'Enrolled',
  lastUsed: 'Last used',
  expires: 'Consent ends',
  never: 'Never',
  noExpiry: 'Until you withdraw',
  delegationsHeading: 'Access to your voiceprint',
  noDelegations: 'No app or person can currently match against your voiceprint.',
  revokeExplanation: 'Revoking here stops matching at OpenKey. Removing a local contact in an app does not revoke access.',
  individualPermission: 'Individual permission · Not shared across apps',
  familyEffect: 'Revoking on all devices also ends this account’s separate voice matching permissions for the listed apps.',
  revokeFamily: 'Revoke on all devices',
  revoke: 'Revoke',
  revoking: 'Revoking…',
  revokeLabel: (name: string) => `Revoke voiceprint access for ${name}`,
  revoked: (name: string) => `Revoked this permission for ${name}. Other permissions are unchanged.`,
  revokedFamily: (name: string, app: string) => `Revoked voice matching for ${name} across all approved ${app} apps, including separate permissions for those apps.`,
  revokeFailed: 'Could not revoke this access. Try again.',
  revokeGone: 'This access had already ended.',
  // Nothing was recorded and the access is still listed, so trying again is safe.
  nodeRevocationFailed: 'Could not revoke access on your TinyCloud node. Try again.',
  notified: 'The app was notified.',
  notNotified: 'The app could not be notified right now; the access is revoked regardless.',
  receiptsHeading: 'Consent receipts',
  receiptDownload: 'Download receipt',
  receiptLabel: (label: string, date: string) => `Download receipt: ${label}, ${date}`,
  receiptFailed: 'Could not download the receipt. Try again.',
  activityHeading: 'Activity',
  noActivity: 'No biometric activity yet.',
  deleteHeading: 'Delete my voiceprint',
  deleteBody: 'Revokes every access listed above, withdraws your consent and starts deleting any stored voiceprint. Your consent records stay so you can keep a copy.',
  deleteAction: 'Delete my voiceprint',
  deleteConfirmTitle: 'Delete your voiceprint?',
  deleteConfirmBody: 'This revokes every app and person with access, withdraws your consent, and starts deleting any stored voiceprint. If deletion does not finish right away, you can try again here. To use voice matching again you would enrol from scratch.',
  deleteConfirmBodyDark: 'This revokes every app and person with access, withdraws your consent, and starts deleting any stored voiceprint. If deletion does not finish right away, you can try again here.',
  cancel: 'Cancel',
  deleting: 'Deleting…',
  deleted: 'Your voiceprint was deleted and all access to it was revoked.',
  deletePending: 'Access was revoked and no active consent remains. Deletion did not finish; try again below to complete it.',
  deleteFailed: 'Could not delete your voiceprint. Try again.',
  nothingToDelete: 'There is no voiceprint to delete.',
  eventLabel: (eventType: string) => EVENT_LABELS[eventType] ?? eventType,
  purposeLabel: (purpose: string) => PURPOSE_LABELS[purpose] ?? purpose,
  surfaceLabel: (surface: string) => SURFACE_LABELS[surface] ?? surface,
  statusLabel: (status: VoiceprintStatus) => STATUS_LABELS[status] ?? status,
  requesterLabel: (delegation: Pick<BiometricsDelegation, 'requesterName' | 'requesterDid'>) =>
    delegation.requesterName ?? delegation.requesterDid ?? 'Unnamed requester',
};

export function formatBiometricsDate(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
