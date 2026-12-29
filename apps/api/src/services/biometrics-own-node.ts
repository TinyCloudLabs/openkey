// Whether a voiceprint can be deleted from the owner's own node now, decided through the deletion's own code: what the
// ledger says is stored and where, the node egress session, and the identity check (biometrics-space-writer.ts).
import type { PrismaClient } from '@openkey/db';
import { biometricAuditLog, type BiometricConsentRecordRow } from './biometrics-consent';
import { parseBiometricsNodeUrl, storageNodeReader } from './biometrics-space-writer';
import { egressUserNodeRunner, ledgerStorageHost, storedTemplateHost } from './biometrics-storage-host';
import { hasStoredTemplate } from './biometrics-template-erasure';
import { NodeEgressError, egressAnswers, type NodeEgressOptions } from './node-egress-gate';

/** For the request to TinyCloud's node, on top of its name lookup (NODE_EGRESS_LIMITS.lookupTimeoutMs). */
const OWN_SIDE_TIMEOUT_MS = 5_000;

/** Whether a voiceprint sealed under its own key may be on the node: any write of one since the last confirmed deletion. */
function mayHaveOwnKey(records: readonly Pick<BiometricConsentRecordRow, 'eventType' | 'storageOutcome'>[]): boolean {
  let may = false;
  for (const { eventType, storageOutcome } of records) {
    if (eventType === 'template_stored' && storageOutcome) may = true;
    if (eventType === 'template_purged' || eventType === 'template_store_failed') may = false;
  }
  return may;
}

/**
 * Can OpenKey use the owner's own node to delete their voiceprint now?
 *   - `not_on_own_node`: nothing on a node of the owner's own is left to delete. Never while a deletion there is open,
 *     failed or unconfirmed, or a recording may be running;
 *   - `usable`: that node answers, and the deletion accepts it. No promise that the deletion succeeds at once: it waits
 *     for a recording in progress, and a later step, such as sign-in on the node, can still fail;
 *   - `not_usable`: that node gives no answer, or one the deletion does not accept. One such answer proves nothing: a
 *     brief fault of OpenKey's, or one on the route to that single node, can still look like it. A node that serves no
 *     named keys (any more) is `not_usable` when a voiceprint sealed under its own key may be on it.
 * Throws when OpenKey's own side is at fault, and then says nothing about the node: an unreadable ledger, no valid
 * configured node, or an egress that cannot be set up or reach TinyCloud's node either. With no voiceprint stored
 * anywhere only the ledger is needed, so the other two do not matter. TinyCloud's node is asked only when the owner's
 * gave no answer. Reads the ledger and `/info`; signs, unseals, writes and logs nothing. Takes at most 30 seconds after
 * the ledger read.
 */
export async function checkOwnVoiceprintNode(
  database: Pick<PrismaClient, 'biometricConsentRecord'>,
  userId: string,
  options: { env?: Record<string, string | undefined>; egress?: NodeEgressOptions } = {},
): Promise<'not_on_own_node' | 'usable' | 'not_usable'> {
  const { env = process.env, egress = {} } = options;
  const records = await biometricAuditLog(database, userId);
  if (!hasStoredTemplate(records)) return 'not_on_own_node';
  const nodeUrl = parseBiometricsNodeUrl(env.TINYCLOUD_BIOMETRICS_NODE_URL, env);
  if (!nodeUrl) throw new Error('biometrics node is not configured');
  const storageHost = storedTemplateHost(records) ?? null;
  if (ledgerStorageHost(storageHost, nodeUrl) === null) return 'not_on_own_node';

  let answered = false;
  const runUserNode = egressUserNodeRunner({ ...egress, onAnswer: () => { answered = true; } });
  try {
    const { namedKeys } = await storageNodeReader({ nodeUrl }, runUserNode)(storageHost);
    return namedKeys || !mayHaveOwnKey(records) ? 'usable' : 'not_usable';
  } catch (error) {
    if (answered) return 'not_usable';
    if (!(error instanceof NodeEgressError)) throw error;
    switch (error.code) {
      // Refused by the egress, for the deletion too.
      case 'invalid_host':
      case 'private_address':
      case 'response_too_large':
        return 'not_usable';
      // No answer. The runtime gives the same errors when the fault is on this side, so ask a node that is known to be up.
      case 'dns_failed':
      case 'connect_timeout':
      case 'request_failed':
      case 'timeout':
      case 'aborted':
        if (await egressAnswers(nodeUrl, { ...egress, requestTimeoutMs: OWN_SIDE_TIMEOUT_MS })) return 'not_usable';
        throw new Error('biometrics node egress is not working');
      default:
        throw error;
    }
  }
}
