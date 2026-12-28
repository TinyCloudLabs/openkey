import { hexBytes, messageAsksSiteErase, parseSiweFields } from '@openkey/capability-review';
import type { ISigner } from '@tinycloud/sdk-core';
import { HTTPException } from 'hono/http-exception';
import type { Hex } from 'viem';
import { OWNER_ONLY_MESSAGE } from './app-key-refusal';
import { ED25519_DID_KEY } from './own-node-egress';

/** The last refusal, answered as the routes' own earlier one: 403 `app_key_grant_refused`. */
export class SigningRefused extends HTTPException {
  constructor() {
    super(403, { message: OWNER_ONLY_MESSAGE });
  }

  override getResponse(): Response {
    return Response.json({ error: OWNER_ONLY_MESSAGE, code: 'app_key_grant_refused' }, { status: 403 });
  }
}

/**
 * Signs one message with an opened key (EIP-191). Every route and service that signs a message goes through here, so
 * the last refusal holds for the signers that compose their own message too. The routes refuse such a request earlier,
 * before anything is prepared.
 */
export async function signMessageWithKey(privateKey: Hex, message: string | { raw: Hex | Uint8Array }): Promise<Hex> {
  let signed: string | { raw: Uint8Array };
  if (typeof message === 'string') {
    signed = message;
  } else {
    const raw = typeof message.raw === 'string' ? hexBytes(message.raw) : message.raw;
    if (!raw) throw new Error('raw message must be even-length 0x hex');
    signed = { raw };
  }
  if (messageAsksSiteErase(typeof signed === 'string' ? signed : new TextDecoder().decode(signed.raw))) throw new SigningRefused();
  const { createWalletFromPrivateKey } = await import('@openkey/tee');
  return createWalletFromPrivateKey(privateKey).signMessage({ message: signed });
}

/**
 * The key as the TinyCloud SDK takes it: it signs the messages the SDK composes with `signMessageWithKey`, and the SDK
 * never holds the key itself. `ownNode`: the session is with a node the owner named, whose peer id must be an Ed25519
 * key, as in the account bootstrap.
 */
export function tinyCloudSigner(privateKey: string, options: { chainId?: number; ownNode?: boolean } = {}): ISigner {
  const key = (/^0x/i.test(privateKey) ? `0x${privateKey.slice(2)}` : `0x${privateKey}`) as Hex;
  return {
    getAddress: async () => (await import('@openkey/tee')).getAddressFromPrivateKey(key),
    getChainId: async () => options.chainId ?? 1,
    signMessage: async (message) => {
      const raw = typeof message === 'string' ? null : Uint8Array.from(message);
      if (options.ownNode) requireKeyUri(raw ? new TextDecoder().decode(raw) : message as string);
      return signMessageWithKey(key, raw ? { raw } : message as string);
    },
  };
}

/** The URI of a sign-in the SDK composed: a node's peer id, or a session key's DID URL. Other messages have none. */
function requireKeyUri(message: string): void {
  if (!/^URI:/m.test(message)) return;
  const siwe = parseSiweFields(message);
  if (!siwe.ok || !ED25519_DID_KEY.test(siwe.fields.uri.split('#', 1)[0]!)) {
    throw new Error("The peer id this node sent isn't a key DID.");
  }
}
