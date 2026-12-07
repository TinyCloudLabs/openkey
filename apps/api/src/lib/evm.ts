import { secp256k1 } from '@noble/curves/secp256k1';
import { base58 } from '@scure/base';
import { getAddress, hashMessage, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, publicKeyToAddress } from 'viem/accounts';

export interface LocalWallet {
  readonly address: `0x${string}`;
  readonly publicKey: Hex;
  readonly privateKey: Hex;
  getAddress(): Promise<string>;
  getChainId(): Promise<number>;
  signMessage(message: string | Uint8Array): Promise<Hex>;
}

/** Synchronously recover the EIP-55 signer address of an EIP-191 personal_sign signature. */
export function verifyMessageSync(message: string | Uint8Array, signature: string): string {
  if (typeof signature !== 'string' || (!signature.startsWith('0x') && !signature.startsWith('0X'))) {
    throw new Error('Invalid signature');
  }
  const sigHex = signature.slice(2);
  if (!/^[0-9a-fA-F]+$/.test(sigHex)) {
    throw new Error('Invalid signature hex');
  }

  let parsedSig;
  if (sigHex.length === 130) {
    const vByte = Number.parseInt(sigHex.slice(128, 130), 16);
    let recoveryBit: number;
    if (vByte === 27 || vByte === 28) {
      recoveryBit = vByte - 27;
    } else if (vByte === 0 || vByte === 1) {
      recoveryBit = vByte;
    } else {
      throw new Error('Invalid signature recovery value');
    }
    parsedSig = secp256k1.Signature.fromCompact(sigHex.slice(0, 128)).addRecoveryBit(recoveryBit);
  } else if (sigHex.length === 128) {
    // EIP-2098 compact signature: yParity encoded in the top bit of vs.
    const r = BigInt(`0x${sigHex.slice(0, 64)}`);
    const vs = BigInt(`0x${sigHex.slice(64, 128)}`);
    const recoveryBit = Number(vs >> 255n);
    const s = vs & ((1n << 255n) - 1n);
    parsedSig = new secp256k1.Signature(r, s).addRecoveryBit(recoveryBit);
  } else {
    throw new Error('Invalid signature length');
  }

  const digest = hashMessage(typeof message === 'string' ? message : { raw: message });
  const uncompressedPubKey = parsedSig.recoverPublicKey(digest.slice(2)).toRawBytes(false);
  return publicKeyToAddress(`0x${Buffer.from(uncompressedPubKey).toString('hex')}` as Hex);
}

export function encodeBase58(bytes: Uint8Array): string {
  return base58.encode(bytes);
}

export function decodeBase58Bytes(value: string): Uint8Array {
  return base58.decode(value);
}

/**
 * Normalize a 20-byte Ethereum hex address (with or without `0x` and regardless of input case)
 * to its EIP-55 checksummed representation, matching `tinycloud_sdk_wasm::ensure_eip55`.
 */
export function ensureEip55(address: string): `0x${string}` {
  const body = address.startsWith('0x') || address.startsWith('0X') ? address.slice(2) : address;
  if (!/^[0-9a-fA-F]{40}$/.test(body)) {
    throw new Error(`Invalid Ethereum address: ${address}`);
  }
  return getAddress(`0x${body.toLowerCase()}`);
}

export function createLocalWallet(privateKeyHex: string): LocalWallet {
  const body =
    privateKeyHex.startsWith('0x') || privateKeyHex.startsWith('0X') ? privateKeyHex.slice(2) : privateKeyHex;
  if (!/^[0-9a-fA-F]{64}$/.test(body)) {
    throw new Error('Invalid secp256k1 private key');
  }
  const normalizedKey = `0x${body}` as Hex;
  const account = privateKeyToAccount(normalizedKey);
  return {
    address: account.address,
    publicKey: account.publicKey,
    privateKey: normalizedKey,
    getAddress: async () => account.address,
    getChainId: async () => 1,
    signMessage: async (message: string | Uint8Array) =>
      typeof message === 'string'
        ? account.signMessage({ message })
        : account.signMessage({ message: { raw: message } }),
  };
}

export function createRandomWallet(): LocalWallet {
  return createLocalWallet(generatePrivateKey());
}
