// Ed25519 `did:key` identifiers and the public JWK they name.
//
// A `did:key` for an Ed25519 key is `did:key:z` followed by the base58btc
// encoding of 34 bytes: the multicodec prefix `0xed 0x01` and the 32-byte
// public key. Only that exact form is read here; any other key type, length,
// alphabet or a DID URL (path, query or `#fragment`) gives `null`.

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_INDEX: ReadonlyMap<string, number> = new Map(
  [...BASE58_ALPHABET].map((char, index) => [char, index]),
);
const DID_KEY_PREFIX = "did:key:z";
const ED25519_MULTICODEC = [0xed, 0x01] as const;
const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_MULTIKEY_BYTES = ED25519_MULTICODEC.length + ED25519_PUBLIC_KEY_BYTES;
/** A bound on the text before decoding: 34 bytes encode to at most 47 base58btc characters. */
const MAX_MULTIKEY_TEXT = 64;

export interface Ed25519PublicJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
}

/** Base58btc (Bitcoin alphabet) bytes, or `null` for any character outside the alphabet. */
export function decodeBase58btc(text: string): Uint8Array | null {
  const bytes: number[] = [];
  for (const char of text) {
    const value = BASE58_INDEX.get(char);
    if (value === undefined) return null;
    let carry = value;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i]! * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (const char of text) {
    if (char !== "1") break;
    bytes.push(0);
  }
  return Uint8Array.from(bytes.reverse());
}

/** Base58btc (Bitcoin alphabet) text for these bytes. */
export function encodeBase58btc(bytes: Uint8Array): string {
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i]! << 8;
      digits[i] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let text = "";
  for (const byte of bytes) {
    if (byte !== 0) break;
    text += "1";
  }
  for (let i = digits.length - 1; i >= 0; i--) text += BASE58_ALPHABET[digits[i]!];
  return text;
}

function base64UrlEncode(bytes: Uint8Array): string {
  const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    out += table[a >> 2]!;
    out += table[((a & 0x03) << 4) | ((b ?? 0) >> 4)]!;
    if (b !== undefined) out += table[((b & 0x0f) << 2) | ((c ?? 0) >> 6)]!;
    if (c !== undefined) out += table[c & 0x3f]!;
  }
  return out;
}

/**
 * The public JWK an Ed25519 `did:key` names, or `null` when `did` is anything
 * else: another key type, a wrong length, a character outside base58btc, a
 * non-canonical encoding, or a DID URL with a path, query or fragment.
 */
export function ed25519JwkFromDidKey(did: unknown): Ed25519PublicJwk | null {
  if (typeof did !== "string" || !did.startsWith(DID_KEY_PREFIX)) return null;
  const multikey = did.slice(DID_KEY_PREFIX.length);
  if (multikey.length === 0 || multikey.length > MAX_MULTIKEY_TEXT) return null;
  const bytes = decodeBase58btc(multikey);
  if (!bytes || bytes.length !== ED25519_MULTIKEY_BYTES) return null;
  if (bytes[0] !== ED25519_MULTICODEC[0] || bytes[1] !== ED25519_MULTICODEC[1]) return null;
  // One spelling per key: the text must be exactly what these bytes encode to.
  if (encodeBase58btc(bytes) !== multikey) return null;
  return { kty: "OKP", crv: "Ed25519", x: base64UrlEncode(bytes.subarray(ED25519_MULTICODEC.length)) };
}

/** True when `jwk` is an object naming the same Ed25519 public key as `expected` (`kty`, `crv` and `x`). */
export function sameEd25519PublicKey(jwk: unknown, expected: Ed25519PublicJwk): boolean {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) return false;
  const value = jwk as Record<string, unknown>;
  return value.kty === expected.kty && value.crv === expected.crv && value.x === expected.x;
}
