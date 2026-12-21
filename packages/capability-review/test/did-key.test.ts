// Ed25519 `did:key` identifiers and the public JWK each one names.

import { generateKeyPairSync } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { decodeBase58btc, ed25519JwkFromDidKey, encodeBase58btc, sameEd25519PublicKey } from "../src/index.js";

function freshKey() {
  const jwk = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }) as { kty: string; crv: string; x: string };
  const pub = Buffer.from(jwk.x, "base64url");
  return { jwk, pub, did: `did:key:z${encodeBase58btc(Uint8Array.from([0xed, 0x01, ...pub]))}` };
}

describe("ed25519JwkFromDidKey", () => {
  test("reads a published Ed25519 did:key", () => {
    // The did:key method's Ed25519 example key.
    expect(ed25519JwkFromDidKey("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")).toEqual({
      kty: "OKP",
      crv: "Ed25519",
      x: "Lm_M42cB3HkUiODQsXRcweM6TByfzEHGO9ND274JcOY",
    });
  });

  test("gives back the public key of freshly made keys", () => {
    for (let i = 0; i < 50; i++) {
      const { jwk, did } = freshKey();
      expect(did.startsWith("did:key:z6Mk")).toBe(true);
      expect(ed25519JwkFromDidKey(did)).toEqual({ kty: "OKP", crv: "Ed25519", x: jwk.x });
    }
  });

  test("refuses every other key type, length or spelling", () => {
    const { pub, did } = freshKey();
    const encode = (bytes: number[]) => `did:key:z${encodeBase58btc(Uint8Array.from(bytes))}`;
    const refused: unknown[] = [
      "",
      "did:key:",
      "did:key:z",
      did.replace("did:key:z", "did:key:Z"),
      did.replace("did:key:", "did:web:"),
      did.replace("did:key:z", "did:key:m"),
      `${did}#${did.slice("did:key:".length)}`,
      `${did}/path`,
      `${did}?query`,
      ` ${did}`,
      `${did} `,
      `${did}0`,
      did.slice(0, -1),
      did.replace("z6Mk", "z6MkO"),
      did.slice(0, 12) + "l" + did.slice(13),
      `did:key:z1${did.slice("did:key:z".length)}`,
      // secp256k1 (0xe7 0x01) and X25519 (0xec 0x01) keys.
      encode([0xe7, 0x01, 0x02, ...pub]),
      encode([0xec, 0x01, ...pub]),
      // An Ed25519 prefix with a short or long key.
      encode([0xed, 0x01, ...pub.subarray(1)]),
      encode([0xed, 0x01, ...pub, 0x00]),
      encode([0xed, 0x00, ...pub]),
      `did:key:z${"1".repeat(80)}`,
      null,
      undefined,
      42,
      {},
      [did],
    ];
    for (const value of refused) expect(ed25519JwkFromDidKey(value), String(value)).toBeNull();
  });
});

describe("base58btc", () => {
  test("round-trips bytes, keeping leading zero bytes", () => {
    for (const bytes of [[], [0], [0, 0, 1], [0xff, 0xff], [0xed, 0x01, ...Array(32).fill(7)]]) {
      const value = Uint8Array.from(bytes);
      expect([...decodeBase58btc(encodeBase58btc(value))!]).toEqual(bytes);
    }
    expect(encodeBase58btc(Uint8Array.from([0, 0, 1]))).toBe("112");
  });

  test("refuses characters outside the alphabet", () => {
    for (const text of ["0", "O", "I", "l", "+", "/", "=", "abc!"]) expect(decodeBase58btc(text)).toBeNull();
  });
});

describe("sameEd25519PublicKey", () => {
  test("matches on kty, crv and x only", () => {
    const { jwk } = freshKey();
    const expected = { kty: "OKP", crv: "Ed25519", x: jwk.x } as const;
    expect(sameEd25519PublicKey({ ...expected }, expected)).toBe(true);
    expect(sameEd25519PublicKey({ ...expected, kid: "k" }, expected)).toBe(true);
    expect(sameEd25519PublicKey({ ...expected, x: freshKey().jwk.x }, expected)).toBe(false);
    expect(sameEd25519PublicKey({ ...expected, crv: "X25519" }, expected)).toBe(false);
    expect(sameEd25519PublicKey({ kty: "EC", crv: "Ed25519", x: jwk.x }, expected)).toBe(false);
    for (const value of [null, undefined, "x", [expected]]) expect(sameEd25519PublicKey(value, expected)).toBe(false);
  });
});
