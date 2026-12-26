// The key a voiceprint is sealed under (TC-4655): the named key `biometrics/voiceprint/v1` on the owner's `default`
// encryption network. The node makes it from a random seed of its own, so it can be destroyed without touching the
// owner's other keys; an envelope sealed under a destroyed key opens for nobody, wherever a copy of it is.
//
// Creating the key and sealing under it go through the TinyCloud SDK (biometrics-space-writer.ts). Destroying it is
// here: the node takes no delegation for that, only one message signed by the owner, naming the node and exactly this
// key. The key's seed is gone from the node once it answers.
import { randomBytes } from 'node:crypto';
import { ensureEip55, siweToDelegationHeaders } from '@tinycloud/node-sdk-wasm';
import { Wallet } from 'ethers';
import { BIOMETRICS_VOICEPRINT_KEY_PATH } from './biometrics-consent-link';
import { ed25519KeyOfDid } from './did-key';

/** What a node lists in `/info` when it serves named keys. */
export const NAMED_KEYS_FEATURE = 'encryption-named-keys-v1';
export const VOICEPRINT_KEY_CREATE = 'tinycloud.encryption/key.create';
const VOICEPRINT_KEY_DELETE = 'tinycloud.encryption/key.delete';
/** The node refuses an owner's delete message that lasts more than 300 seconds. */
const DELETE_MESSAGE_SECONDS = 120;
const REQUEST_TIMEOUT_MS = 15_000;

/** The owner's `default` encryption network. */
export function ownerEncryptionNetwork(address: string): string {
  return `urn:tinycloud:encryption:did:pkh:eip155:1:${ensureEip55(address)}:default`;
}

export function voiceprintKeyUrn(address: string): string {
  return `${ownerEncryptionNetwork(address)}/${BIOMETRICS_VOICEPRINT_KEY_PATH}`;
}

export type VoiceprintNodeInfo = { nodeDid: string; namedKeys: boolean };

/** The node is there but does not serve: a 5xx, from it or from a proxy in front of it. */
export class NodeNotServingError extends Error {}

/** The identity of the node at `host`, and whether it serves named keys. Throws when the node does not say. */
export async function readVoiceprintNodeInfo(host: string): Promise<VoiceprintNodeInfo> {
  const response = await fetch(`${host}/info`, { redirect: 'error', signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  if (!response.ok) {
    await response.body?.cancel();
    if (response.status >= 500) throw new NodeNotServingError(`biometrics node info failed: ${response.status}`);
    throw new Error(`biometrics node info failed: ${response.status}`);
  }
  const info = await response.json() as { nodeId?: unknown; features?: unknown } | null;
  if (typeof info?.nodeId !== 'string' || !ed25519KeyOfDid(info.nodeId) || !Array.isArray(info.features)) {
    throw new Error('biometrics node info is malformed');
  }
  return { nodeDid: info.nodeId, namedKeys: info.features.includes(NAMED_KEYS_FEATURE) };
}

/**
 * The owner's message that destroys the voiceprint key, and only that key, on the node `nodeDid`. Throws unless
 * `nodeDid` is an Ed25519 `did:key` and nothing else: it becomes a line of the text the owner's key signs.
 */
export function buildVoiceprintKeyDeleteSiwe(input: { address: string; nodeDid: string; issuedAt: Date; nonce?: string }): string {
  if (!ed25519KeyOfDid(input.nodeDid)) throw new Error('biometrics node identity is malformed');
  const address = ensureEip55(input.address);
  const key = voiceprintKeyUrn(address);
  const recap = { att: { [key]: { [VOICEPRINT_KEY_DELETE]: [{}] } }, prf: [] };
  return [
    'openkey.so wants you to sign in with your Ethereum account:',
    address,
    '',
    `Delete the TinyCloud key ${key}. I further authorize the stated URI to perform the following actions on my behalf: (1) 'tinycloud.encryption': 'key.delete' for '${key}'.`,
    '',
    `URI: urn:tinycloud:encryption:key-delete:${input.nodeDid}`,
    'Version: 1',
    'Chain ID: 1',
    `Nonce: ${input.nonce ?? randomBytes(16).toString('hex')}`,
    `Issued At: ${input.issuedAt.toISOString()}`,
    `Expiration Time: ${new Date(input.issuedAt.getTime() + DELETE_MESSAGE_SECONDS * 1000).toISOString()}`,
    'Resources:',
    `- urn:recap:${Buffer.from(JSON.stringify(recap), 'utf8').toString('base64url')}`,
  ].join('\n');
}

/**
 * Destroys the owner's voiceprint key on the node at `host`. `node` is that node's identity as the caller read and
 * checked it: the message names that one, and it is not read again. Returns only once the node has answered:
 *   - `destroyed`: the node deleted it now, or had already;
 *   - `absent`: the owner has no such key there;
 *   - `unsupported`: the node serves no named keys, so it can neither have used one nor destroy one now.
 * Any other answer, or none, throws. Safe to repeat.
 */
export async function destroyVoiceprintKey(input: {
  host: string;
  privateKey: string;
  node: VoiceprintNodeInfo;
}): Promise<'destroyed' | 'absent' | 'unsupported'> {
  const { nodeDid, namedKeys } = input.node;
  if (!namedKeys) return 'unsupported';
  const wallet = new Wallet(`0x${input.privateKey}`);
  const siwe = buildVoiceprintKeyDeleteSiwe({ address: wallet.address, nodeDid, issuedAt: new Date() });
  const authorization = siweToDelegationHeaders({ siwe, signature: await wallet.signMessage(siwe) }) as Record<string, string>;
  const response = await fetch(`${input.host}/encryption/networks/${ownerEncryptionNetwork(wallet.address)}/key-actions/delete`, {
    method: 'POST',
    headers: { ...authorization, 'content-type': 'application/json' },
    body: JSON.stringify({ keyPath: BIOMETRICS_VOICEPRINT_KEY_PATH }),
    redirect: 'error',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (response.status === 404) {
    // The node's own answer only: a 404 from anything in between says nothing about the key.
    const code = (await response.text()).split(':', 1)[0]!.trim();
    if (code === 'key_not_found' || code === 'network_not_found') return 'absent';
    throw new Error('biometrics key delete is not confirmed');
  }
  if (!response.ok) {
    await response.body?.cancel();
    if (response.status >= 500) throw new NodeNotServingError(`biometrics key delete failed: ${response.status}`);
    throw new Error(`biometrics key delete failed: ${response.status}`);
  }
  const answer = await response.json().catch(() => null) as
    { keyPath?: unknown; state?: unknown; deleted?: unknown; alreadyDeleted?: unknown } | null;
  const gone = [answer?.deleted, answer?.alreadyDeleted].flatMap((keys) => (Array.isArray(keys) ? keys : []));
  if (answer?.keyPath !== BIOMETRICS_VOICEPRINT_KEY_PATH || answer.state !== 'deleted' || !gone.includes(BIOMETRICS_VOICEPRINT_KEY_PATH)) {
    throw new Error('biometrics key delete is not confirmed');
  }
  return 'destroyed';
}
