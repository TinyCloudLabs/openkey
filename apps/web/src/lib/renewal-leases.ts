// Renewing permissions in Settings (TC-2946): the account's renewal leases and stopping one.
import { buildSummaryStatements, parseCapabilityReview, parseSiweFields } from '@openkey/capability-review';

export interface RenewalLease {
  leaseCid: string;
  originalCid: string;
  nodeOrigin: string;
  approvedAt: string;
  leaseExpiresAt: string;
  /** The grant's own signed end: where it ends once renewal stops. */
  grantExpiresAt: string | null;
  /** `wallet`: an external wallet signed the lease, so it signs the stop too. */
  signer: 'openkey' | 'wallet';
  reason: string | null;
  /** The approved grant's SIWE message, as signed: its permissions are shown as the approval screen showed them. */
  grantSiwe: string;
  /** A sign-in lease recorded under the session being signed out: signing out stops it. */
  endsOnSignOut: boolean;
}

export const renewalLeaseCopy = {
  title: 'Renewing permissions',
  intro: "These permissions renew automatically. Stopping renewal can't be undone: the permission then ends on the date it had when you approved it, or right away if that date has passed. To renew it again, the app has to ask you.",
  untitled: (host: string) => `Permission on ${host}`,
  empty: 'No permissions are renewing.',
  renewsUntil: 'Renews until',
  approved: 'Approved',
  stop: 'Stop renewal',
  stopping: 'Stopping…',
  stopped: (grantExpiresAt: string | null, now = Date.now()) => {
    const end = grantExpiresAt ? new Date(grantExpiresAt) : null;
    if (!end || Number.isNaN(end.getTime())) return 'Renewal stopped.';
    return end.getTime() <= now
      ? 'Renewal stopped. This permission ends now.'
      : `Renewal stopped. This permission ends on ${end.toLocaleDateString(undefined, { dateStyle: 'medium' })}.`;
  },
  walletPrompt: 'Sign with your wallet to stop renewal.',
  walletPromptProgress: (current: number, total: number) => `Sign with your wallet to stop renewal (${current} of ${total}).`,
  /** Stopping every permission Settings shows together for one app. */
  confirmStopAll: (count: number, name: string) => `Stop ${count} renewing permissions for ${name}?`,
  confirmStopAllBody: "Each one stops renewing and ends on the date it had when you approved it, or right away if that date has passed. This can't be undone.",
  confirmStopAllAction: (count: number) => `Stop ${count}`,
  stoppedAll: (count: number) => `Renewal stopped for all ${count} permissions.`,
  stillRenewing: (left: number, total: number) => `${left} of ${total} permissions are still renewing. Try again.`,
  walletUnavailable: "Your wallet isn't available here. Open this page where your wallet is installed.",
  walletDeclined: "You didn't sign, so renewal is still on.",
  failed: "Couldn't stop renewal, so it's still on. Try again.",
  loadFailed: "Couldn't load your renewing permissions. Reload to try again.",
  /** By a sign-out button on the dashboard, shown only while apps other than this sign-in keep renewing. */
  signOutKeepsRenewing: 'Apps you allowed to stay signed in keep renewing after you sign out.',
  /** The dashboard's link to Renewing permissions in Settings. */
  stopRenewalsLink: 'Stop renewals',
  /** Inside apps, where OpenKey settings is a step away: what signing out ends, then what it leaves on. */
  signOutEndsThisApp: 'Signing out ends this app’s sign-in and its renewal.',
  signOutKeepsOthersRenewing: 'Other apps you allowed to stay signed in keep renewing.',
  stopRenewalsInSettings: 'To stop them, choose Stop renewal under Renewing permissions in OpenKey settings.',
} as const;

/**
 * The approval screen's own summary rows for the signed grant, so the owner sees here what they approved there.
 * Empty when the message carries no readable permissions.
 */
export function leaseStatements(grantSiwe: string): string[] {
  const address = /^(0x[0-9a-fA-F]{40})$/m.exec(grantSiwe)?.[1];
  const chainId = Number(/^Chain ID: ([1-9][0-9]*)$/m.exec(grantSiwe)?.[1]);
  if (!address || !Number.isSafeInteger(chainId)) return [];
  const review = parseCapabilityReview({
    message: grantSiwe,
    signer: { label: 'Owner', address, chainId, provenance: 'managed' },
    editable: false,
    metadataTrust: { status: 'unsigned', reason: 'Settings shows an approved grant' },
    reason: { text: '', source: 'none' },
    requester: { displayName: '', verifiedOrigin: null, appId: null, manifestName: null, manifestNameProvenance: 'none', manifestId: null, manifestIdProvenance: 'none', manifestDigest: null, domainWarning: false, originWarning: false },
  });
  return review.protocol === 'tinycloud-siwe-recap' ? buildSummaryStatements(review.permissions).map((statement) => statement.primaryText) : [];
}

export function nodeHost(origin: string): string {
  try { return new URL(origin).host; } catch { return origin; }
}

/**
 * The host the lease for `cid` (the grant or its lease) was approved for, or null. It is the SIWE domain of the signed
 * grant, which OpenKey bound to the asking site when it was approved, never the requester's own words.
 */
export function revokedGrantHost(leases: RenewalLease[], cid: string): string | null {
  const lease = leases.find((candidate) => candidate.originalCid === cid || candidate.leaseCid === cid);
  if (!lease) return null;
  const grant = parseSiweFields(lease.grantSiwe);
  return grant.ok ? grant.fields.domain : null;
}

type Eip1193Provider = { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> };

/** The owner wallet signs the exact revocation message the API prepared for this lease. */
export async function signLeaseRevocationWithWallet(message: string): Promise<string> {
  const provider = (window as Window & { ethereum?: Eip1193Provider }).ethereum;
  if (!provider) throw new Error(renewalLeaseCopy.walletUnavailable);
  const owner = /^0x[0-9a-fA-F]{40}$/m.exec(message)?.[0]?.toLowerCase();
  const accounts = await provider.request({ method: 'eth_requestAccounts' }) as string[];
  const account = accounts.find((candidate) => candidate.toLowerCase() === owner);
  if (!account) throw new Error(renewalLeaseCopy.walletUnavailable);
  try {
    return await provider.request({ method: 'personal_sign', params: [message, account] }) as string;
  } catch {
    throw new Error(renewalLeaseCopy.walletDeclined);
  }
}
