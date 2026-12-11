// TC-1441: builds the Keystore V3 file of an exported key off the page's main thread (scrypt takes a second or two).
// It receives its own copies of the key and passphrase bytes (transferred, so no other thread holds them), wipes both
// as soon as the keystore is built, and posts back only the encrypted keystore.
import { buildKeystoreV3, wipe, type KeystoreWorkerMessage, type KeystoreWorkerRequest } from './key-export-crypto';

const scope = self as unknown as {
  onmessage: ((event: MessageEvent<KeystoreWorkerRequest>) => void) | null;
  postMessage(message: KeystoreWorkerMessage): void;
};

scope.onmessage = async (event) => {
  const { privateKey, passphrase, n } = event.data;
  let lastReported = 0;
  try {
    const keystore = await buildKeystoreV3(privateKey, passphrase, {
      n,
      onProgress: (fraction) => {
        if (fraction - lastReported < 0.05 && fraction < 1) return;
        lastReported = fraction;
        scope.postMessage({ type: 'progress', fraction });
      },
    });
    scope.postMessage({ type: 'done', keystore });
  } catch {
    scope.postMessage({ type: 'error', message: 'The keystore could not be built on this device.' });
  } finally {
    wipe(privateKey, passphrase);
  }
};
