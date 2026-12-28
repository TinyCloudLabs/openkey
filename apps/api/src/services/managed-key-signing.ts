import type { Hex } from 'viem';
import { createTeeClient, unseal } from '@openkey/tee';
import { messageAsksSiteErase } from '@openkey/capability-review';
import { deriveKeyForRecord } from './key-sealing';
import { SigningRefused, signMessageWithKey } from './message-signing';
import { invalidSiweMessage } from './siwe-message-refusal';
import { containsOrgIssuerAuthorizationPrefix } from './org-key-signing';

const tee = createTeeClient();
export async function unsealManagedKey(
  key: { userId: string | null; sealingContext?: string | null },
  sealedBlob: string,
): Promise<Hex> {
  const sealingKey = await deriveKeyForRecord(tee, key);
  return unseal(sealedBlob, sealingKey) as Promise<Hex>;
}
export async function signManagedKey(
  key: { userId: string | null; sealingContext?: string | null },
  sealedBlob: string,
  message: string,
): Promise<Hex> {
  // TC-3826 backstop: every route refuses such a SIWE with a 400 first.
  if (invalidSiweMessage(message, 'characters')) throw new Error('refusing to sign a SIWE with a forbidden character');
  if (containsOrgIssuerAuthorizationPrefix(message)) {
    throw new Error('refusing to sign an org issuer authorization statement with a personal key');
  }
  if (messageAsksSiteErase(message)) throw new SigningRefused();
  return signMessageWithKey(await unsealManagedKey(key, sealedBlob), message);
}
