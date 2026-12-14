# @openkey/sdk

The official JavaScript/TypeScript SDK for [OpenKey](https://openkey.so) - secure key management powered by passkeys.

## What is OpenKey?

OpenKey provides secure cryptographic key management using passkeys (WebAuthn). Instead of managing seed phrases or private keys directly, OpenKey stores your keys securely and lets you authorize operations with biometric authentication (Face ID, Touch ID, etc.).

**Key features:**
- **Passkey-secured keys** - Keys are protected by WebAuthn, not passwords
- **No seed phrases** - Never worry about losing or exposing recovery phrases
- **Iframe modal signing** - Clean inline UX with auto-fallback to popup
- **External wallet support** - Link and sign with MetaMask, Rainbow, etc.
- **EIP-1193 compatible** - Works with ethers.js, viem, and other web3 libraries

## Installation

```bash
npm install @openkey/sdk
# or
yarn add @openkey/sdk
# or
bun add @openkey/sdk
```

## Quick Start

```typescript
import { OpenKey, OpenKeyEIP1193Provider } from '@openkey/sdk';

// Initialize the SDK (iframe modal by default)
const openkey = new OpenKey({
  host: 'https://openkey.so',
});

// Connect (opens iframe modal for passkey auth + key selection)
const authResult = await openkey.connect();
console.log('Connected:', authResult.address, authResult.keyType);

// Sign a message (opens iframe modal for user approval)
const { signature } = await openkey.signMessage({
  message: 'Hello, OpenKey!',
  keyId: authResult.keyId,
});
```

## UI Modes

The SDK supports three UI modes for auth and signing flows:

| Mode | Description |
|------|-------------|
| `'iframe'` (default) | Inline modal overlay. No popup blockers. Responsive (card on desktop, bottom sheet on mobile). |
| `'popup'` | Separate browser window. Classic approach. May be blocked by browsers. |
| `'redirect'` | Full page navigation to OpenKey. User returns after completion. |

```typescript
// Set default mode in constructor
const openkey = new OpenKey({ mode: 'iframe' });

// Override per operation
await openkey.connect({ mode: 'popup' });
```

### Auto-fallback

When using `'iframe'` mode, the SDK falls back to `'popup'` by itself only when the page reports that its Content Security Policy blocked the OpenKey frame (a `securitypolicyviolation` for `frame-src`, `child-src` or `default-src`). It then falls back at once, shows a brief toast ("Opening in new window..."), and logs a console warning that names the CSP.

A frame that is silent or slow never falls back by itself, because the popup holds a different OpenKey session than the frame. If it is not ready after 15 seconds, the card offers "Open in a new window" ("You may need to sign in again there."), and the user chooses. A block the page does not report, such as one from a browser extension, also gets this offer.

The embedded page posts `{ type: 'openkey:loading' }` to the app as soon as it starts loading, before `openkey:ready`. A host that talks to OpenKey's embed frames without this SDK must ignore message types it does not know.

One mode per `OpenKey` instance: once a flow on an instance has run in a popup (a fallback, the user's choice, or `mode: 'popup'`), the `'iframe'` flows after it on that instance open a popup directly, inside the app's call. `setupAccount()` is the exception: it is a popup by design and does not switch the instance. A page reload creates a new instance, which starts embedded.

To avoid the CSP fallback, add to your CSP:

```
frame-src https://openkey.so;
```

## API Reference

### `new OpenKey(options)`

```typescript
const openkey = new OpenKey({
  host: 'https://openkey.so',  // OpenKey server URL
  appName: 'My App',           // Display name in auth UI
  mode: 'iframe',              // 'iframe' | 'popup' | 'redirect'
  externalProvider: provider,  // Optional: app-provided wallet for external key signing
});
```

### `openkey.connect(opts?)`

Authenticate and select a key.

```typescript
const { address, keyId, keyType } = await openkey.connect();
// keyType: 'MANAGED' (TEE-secured) or 'EXTERNAL' (linked wallet)
```

### `openkey.signMessage(request, opts?)`

Sign a message. External keys route directly to the user's wallet.

```typescript
const { signature, address } = await openkey.signMessage({
  message: 'Hello, World!',
  keyId: 'key-id-from-connect',
});
```

### `openkey.signTypedData(request, opts?)`

Sign EIP-712 typed data.

```typescript
const { signature } = await openkey.signTypedData({
  domain: { name: 'My App', version: '1', chainId: 1 },
  types: { Message: [{ name: 'content', type: 'string' }] },
  primaryType: 'Message',
  message: { content: 'Hello!' },
  keyId: 'key-id-from-connect',
});
```

### `openkey.linkWallet(opts?)`

Link an external wallet to the user's OpenKey account.

```typescript
const { address, keyId } = await openkey.linkWallet();
```

### `openkey.nostr`

Connect one managed Nostr identity and sign a bounded NIP-01 event. Nostr uses
BIP-340 Schnorr keys and does not reuse the Ethereum signing path.

```typescript
const identity = await openkey.nostr.connect({
  relayUrl: 'wss://relay.example',
});

const event = await openkey.nostr.signEvent(identity.keyId, {
  pubkey: identity.pubkey,
  created_at: Math.floor(Date.now() / 1000),
  kind: 9,
  tags: [['h', 'channel-id']],
  content: 'Hello from OpenKey',
});
```

`connect()` returns only public identity metadata. `signEvent()` can sign kind
`9` channel messages and relay-bound kind `22242` NIP-42 events; OpenKey shows
consent unless an active grant covers the exact origin, key, kind, and relay.
Verify the returned event independently before publishing it. See the
[managed Nostr signing guide](../../docs/nostr-signing.md) for limits and
rollout requirements.

### `OpenKeyEIP1193Provider`

A drop-in EIP-1193 provider that routes signing through OpenKey. Handles both managed and external keys transparently.

```typescript
import { OpenKey, OpenKeyEIP1193Provider } from '@openkey/sdk';

const openkey = new OpenKey({ host: 'https://openkey.so' });
const authResult = await openkey.connect();

// Create provider that works with ethers.js, viem, etc.
const provider = new OpenKeyEIP1193Provider(openkey, authResult);
```

## Integration with ethers.js

```typescript
import { OpenKey, OpenKeyEIP1193Provider } from '@openkey/sdk';
import { BrowserProvider } from 'ethers';

const openkey = new OpenKey({ host: 'https://openkey.so' });
const authResult = await openkey.connect();
const provider = new OpenKeyEIP1193Provider(openkey, authResult);

const ethersProvider = new BrowserProvider(provider);
const signer = await ethersProvider.getSigner();
```

## Integration with TinyCloud

Give `TinyCloudWeb` a `manifest` that lists what your app needs. A sign-in with **no** manifest asks for
`decrypt` on the account's whole default encryption network, and OpenKey refuses that from any site that is not
one of its own apps. List only what the app uses, and leave `tinycloud.encryption` out of the manifest.

Pass the `OpenKey` client to `TinyCloudWeb` and call `signIn()` from the click handler. Sign-in uses embedded
OpenKey modals by default (no popup blocker issues, including for voiceprint requests), or one popup window when
configured with `mode: 'popup'`. Don't call `openkey.connect()` first. This needs `@openkey/sdk` 0.13.0-beta.9 or later.

```typescript
import { OpenKey } from '@openkey/sdk';
import { TinyCloudWeb } from '@tinycloud/web-sdk';

const openkey = new OpenKey({ host: 'https://openkey.so', appName: 'Example Notes' });
const tcw = new TinyCloudWeb({
  openkey: { client: openkey },
  // Required: without it the sign-in requests whole-network decrypt and OpenKey refuses it.
  manifest: { app_id: 'com.example.notes', name: 'Example Notes' },
});

signInButton.onclick = async () => {
  try {
    await tcw.signIn(); // opens the one OpenKey window
  } catch (error) {
    // A blocked window: show a button that calls signIn() again from its own click.
    if ((error as { code?: string })?.code === 'POPUP_BLOCKED') return showRetryButton();
    throw error;
  }
  await tcw.kv.put('hello', 'world');
};
```

### Voiceprints

An app that asks for a voiceprint adds a `biometrics` block to its manifest. OpenKey then shows a voiceprint screen in
the same window, after the sign-in approval, where the person also sees which storage node keeps their voiceprint. The
app makes the voiceprint on the device; TinyCloud receives only a voiceprint, never audio. The template schema is
`tinycloud.biometrics.voiceprint/v1`, and `dim` is at least 64.

```typescript
const tcw = new TinyCloudWeb({
  openkey: { client: openkey },
  manifest: {
    app_id: 'xyz.tinycloud.voiceprints',
    name: 'TinyCloud Voiceprints',
    biometrics: {
      modality: 'voiceprint',
      actions: ['enroll', 'match'],
      purpose: 'Sign in with your voice',
      retention: 'Until you revoke access or delete it in OpenKey',
      exported: false,
      audioStored: false,
      durationSeconds: 30 * 86400, // at most one year
    },
  },
});

signInButton.onclick = async () => {
  await tcw.signIn();
  const grant = tcw.biometricsGrant; // undefined when the person declined the voiceprint screen
  if (!grant) return;
  const voice = tcw.biometrics(grant);

  const { enrolled, storageHost } = await voice.status();
  // Use the same model_id for enroll and match.
  const embedding: Float32Array = await embedOnDevice(audio); // then discard the audio
  if (!enrolled) {
    await voice.enroll({
      schema: 'tinycloud.biometrics.voiceprint/v1',
      embedding_fp32_b64: embedding, // a Float32Array; dim defaults to its length
      model_id: 'sherpa-onnx-nemo-en-titanet-large',
      model_version: 'sherpa-onnx-nemo-en-titanet-large',
      enrolled_speech_secs: 8,
    });
  }
  const matched: boolean = await voice.match({
    embedding_fp32_b64: await embedOnDevice(probeAudio),
    model_id: 'sherpa-onnx-nemo-en-titanet-large',
  });
  // voice.revoke() ends this app's access. Deleting the voiceprint is done in OpenKey: Settings → Biometrics.
};
```

`enroll` creates a voiceprint and never replaces one: when one exists it is refused with `409 template_exists`.

### `openkey.beginTinyCloudSignIn(options)`

The unified sign-in flow that `TinyCloudWeb` uses. Uses embedded (`'iframe'`) mode by default, or opens one popup
window in the click handler when configured with `mode: 'popup'`. `authorize(prepare)` shows OpenKey's key choice,
calls `prepare(identity)` to build the request for the chosen key, shows the approval (and optional voiceprint
consent), and resolves after `options.verify` accepted the signed result. `cancel()` ends the flow and closes any
open modal or popup. `supportsTinyCloudSignIn()` returns `true` for embedded mode and checks popup availability for
popup mode; `getContinuationProvider()` is an EIP-1193 provider that opens nothing for `eth_accounts` or `eth_chainId`.

## Development

For local development, point the SDK to your local OpenKey instance:

```typescript
const openkey = new OpenKey({
  host: 'http://localhost:5173',
});
```

## Browser Support

OpenKey requires WebAuthn support:
- Chrome 67+
- Firefox 60+
- Safari 13+
- Edge 79+

Iframe mode requires cross-origin WebAuthn support:
- Chrome 84+
- Firefox 84+
- Safari 14.5+

## Security

- Keys never leave the OpenKey TEE (Trusted Execution Environment)
- All signing operations require explicit user approval via passkey
- No seed phrases or private keys to manage or lose
- Iframe communicates via `postMessage` with origin validation
- Auto-fallback to popup ensures signing always works

## Links

- [OpenKey Website](https://openkey.so)
- [GitHub](https://github.com/TinyCloudLabs/openkey)
- [TinyCloud Integration](https://tinycloud.xyz)

## License

MIT
