// The host a revoked grant was approved for, for the revoke signing screen. OpenKey knows it only for a grant it
// holds a renewal lease for (the same list Settings shows); any other grant has no holder to name, and the screen
// shows the short CID alone.
import { revokedGrantHost, type RenewalLease } from './renewal-leases';

/** One read of the account's renewal leases (a read an embedded frame may send); null when it fails or names nothing. */
export async function lookupRevokedGrantHost(listLeases: () => Promise<{ leases: RenewalLease[] }>, cid: string): Promise<string | null> {
  try {
    return revokedGrantHost((await listLeases()).leases, cid);
  } catch {
    return null;
  }
}
