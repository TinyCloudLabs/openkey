// Two predicates for the approval screen: one for the one-hour expiry start
// (`isOnceTier`: access to all secrets or all encrypted data), one for the
// sensitive renewal default and 30-day window and lease caps (TC-4599)
// (`renewalNeedsSensitiveConfirm`: any secret or decryption access, plus every
// grant covered by the API's sensitive-renewal caps). Both read
// capability-review's structural classifiers so the catalog, the UI and the
// server agree on the set.
import {
  grantIsBroadOnce,
  grantIsOwnBotHistoryKey,
  grantIsOwnShareFolder,
  grantOnceReach,
  grantReachesSecretDataOrDecryption,
  isBotHistoryKeyEntry,
  renewalEntryVerdict,
  secretLifetimeCapApplies,
  type CapabilityGrant,
  type OnceReach,
} from '@openkey/capability-review';

/**
 * The one-hour approval tier: any grant capability-review's
 * `grantIsBroadOnce` places there (access to all secrets or all encrypted
 * data, or a shape it cannot place). Drives `onceDefaultExpiryMs` and the
 * matching copy note; never drives the renewal checkbox or the "Renew
 * sensitive access?" confirm step.
 */
export function isOnceTier(grants: readonly CapabilityGrant[]): boolean {
  return grants.some(grantIsBroadOnce);
}

/**
 * What the one-hour tier reaches across these grants, for the caution under the length choice: a whole network over
 * the secrets over a wide range of data. Null where no grant is in the tier.
 */
export function onceReachOf(grants: readonly CapabilityGrant[]): OnceReach | null {
  const reaches = grants.map(grantOnceReach);
  return reaches.includes('network') ? 'network' : reaches.includes('secrets') ? 'secrets' : reaches.includes('wide') ? 'wide' : null;
}

/**
 * Sensitive grants for renewal: the checkbox starts unticked (the owner opts in), and renewing them caps each renewed
 * window and the lease at 30 days (TC-4599).
 * Applies wherever any of three holds: the Once tier (`isOnceTier`), the grant reaches secret data or decryption
 * (`grantReachesSecretDataOrDecryption`), or the shared `renewalEntryVerdict` (the rule
 * `leaseReachesSecrets` in apps/api/src/services/renewal-lease.ts runs) does not call it `none`. The signer's own
 * `default/share/` folder (`grantIsOwnShareFolder`) and exact reserved bot-history key (`grantIsOwnBotHistoryKey`) are
 * not treated as sensitive here.
 * Used only for renewal (box default and the 30-day caps), never for the expiry tier.
 */
export function renewalNeedsSensitiveConfirm(grants: readonly CapabilityGrant[]): boolean {
  return isOnceTier(grants) || grants.some((grant) =>
    !grantIsOwnShareFolder(grant) && !grantIsOwnBotHistoryKey(grant) && (
      grantReachesSecretDataOrDecryption(grant) ||
      renewalEntryVerdict({
        service: grant.service, space: grant.space, path: grant.path, actions: grant.actions.map((action) => action.ability),
      }) !== 'none'));
}

/**
 * D11/D12: the box starts ticked only for a request that signed `purpose: "standing"` (a missing purpose
 * is a task) and needs no confirm to renew. The caller shows the box only where the request signed `renewal`.
 */
export function renewalStartsTicked(purpose: unknown, grants: readonly CapabilityGrant[]): boolean {
  return purpose === 'standing' && !renewalNeedsSensitiveConfirm(grants);
}

/**
 * Conservative pre-SIWE default check for requested approval permissions so standing links
 * can send their renewal choice on the initial `/prepare` without a second round-trip.
 */
export function initialApprovalRenewalStartsTicked(
  purpose: unknown,
  entries: readonly { service: string; space: string; path: string; actions: readonly string[] }[],
): boolean {
  if (purpose !== 'standing' || entries.length === 0) return false;
  if (secretLifetimeCapApplies(entries, { networkDecrypt: true })) return false;
  return entries.every((entry) => {
    if (isBotHistoryKeyEntry(entry)) return true;
    const service = entry.service.trim().toLowerCase();
    const path = entry.path.trim().toLowerCase();
    if (service === 'tinycloud.encryption' || service === 'encryption') return false;
    if (service === 'tinycloud.signing' || service === 'signing') return false;
    if (service === 'tinycloud.secrets' || service === 'secrets') return false;
    if (path === '' || path === '/') return false;
    if (entry.actions.some((action) => {
      const lower = action.toLowerCase();
      return (
        lower.includes('*') ||
        lower.includes('decrypt') ||
        lower.includes('secret') ||
        lower.includes('host') ||
        lower === 'bind' ||
        lower.endsWith('/bind') ||
        lower === 'deploy' ||
        lower.endsWith('/deploy')
      );
    })) {
      return false;
    }
    return renewalEntryVerdict(entry) === 'none';
  });
}
