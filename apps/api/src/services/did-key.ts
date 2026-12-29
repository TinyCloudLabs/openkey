// Ed25519 `did:key` identities.
import { decodeBase58, encodeBase58, getBytes, toBeHex } from 'ethers';

const DID_KEY = /^did:key:z[1-9A-HJ-NP-Za-km-z]{40,60}$/;

/** The Ed25519 public key a `did:key` names, or null when it names none. */
export function ed25519KeyOfDid(did: string): Uint8Array | null {
  if (!DID_KEY.test(did)) return null;
  try {
    const bytes = getBytes(toBeHex(decodeBase58(did.slice(9)), 34));
    if (bytes[0] !== 0xed || bytes[1] !== 0x01 || `did:key:z${encodeBase58(bytes)}` !== did) return null;
    return bytes.slice(2);
  } catch {
    return null;
  }
}
