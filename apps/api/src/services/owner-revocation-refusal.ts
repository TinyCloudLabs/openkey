import { OWNER_REVOCATION_REFUSED } from '@openkey/capability-review';

/**
 * A managed key was asked to sign a `ucan:` sign-in message (the node reads it as a revocation) that carries
 * resources or has no end time or a far one. `signManagedKey` throws it so every route that signs with a managed key
 * refuses such a message, whether or not the route checked first.
 */
export class OwnerRevocationRefusedError extends Error {
  readonly code = OWNER_REVOCATION_REFUSED.code;
  constructor() {
    super(OWNER_REVOCATION_REFUSED.apiMessage);
    this.name = 'OwnerRevocationRefusedError';
  }
}
