# webpush-zero

Zero-dependency [Web Push](https://developer.mozilla.org/docs/Web/API/Push_API) sender for Node.js 20+.
Implements payload encryption ([RFC 8291](https://www.rfc-editor.org/rfc/rfc8291), `aes128gcm`) and
sender authentication ([VAPID, RFC 8292](https://www.rfc-editor.org/rfc/rfc8292)) using only `node:crypto`
and the global `fetch`.

## Why

The popular [`web-push`](https://www.npmjs.com/package/web-push) package works well but pulls in a tree of
dependencies. This library is about 100 lines with none, so there is nothing extra to audit, update or
supply-chain-attack. It is verified against the RFC 8291 Appendix A test vector. It sends messages only;
it does not manage subscriptions or support legacy `aesgcm` encoding.

## Install

```sh
npm install webpush-zero
```

## Quick start

1. Generate VAPID keys once and store them (the file is created with mode `0600`; keep it out of git):

```js
import { loadOrCreateVapidKeys } from 'webpush-zero';
const keys = loadOrCreateVapidKeys('./vapid.json'); // { privateKey: JWK, publicKey: base64url }
```

2. In the browser, subscribe with the public key and send the result to your server:

```js
const reg = await navigator.serviceWorker.register('/sw.js');
const sub = await reg.pushManager.subscribe({
  userVisibleOnly: true,
  applicationServerKey: PUBLIC_KEY, // keys.publicKey from the server (base64url string is accepted)
});
await fetch('/api/subscribe', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(sub) });
```

3. Send from Node:

```js
import { sendNotification } from 'webpush-zero';

const status = await sendNotification(subscription, { title: 'Hello', body: 'It works' }, {
  subject: 'mailto:you@example.com',
  keys,
});
if (status === 404 || status === 410) { /* subscription expired: delete it */ }
```

## API

All functions are ESM named exports; types are in `src/index.d.ts`.

- `encrypt(keys, payload, options?)` returns a `Buffer` with the full `aes128gcm` body. `keys` is `{ p256dh, auth }`;
  `payload` is a string or `Uint8Array`. `options.senderPrivateKey` and `options.salt` exist only to reproduce
  test vectors; by default a fresh key and salt are generated per call.
- `generateVapidKeys()` returns `{ privateKey, publicKey }` (private key as JWK, public key as base64url uncompressed point).
- `loadOrCreateVapidKeys(path)` reads the JSON file, or generates and saves keys on first use.
- `vapidHeaders({ endpoint, subject, keys, ttl = 43200, urgency = 'normal' })` returns the request headers
  (`Authorization: vapid t=..., k=...`, `TTL`, `Urgency`, `Content-Encoding: aes128gcm`, `Content-Type`).
  The JWT `aud` is the endpoint origin and it expires in 12 hours.
- `DEFAULT_PUSH_SERVICES`: hostname patterns for FCM, Mozilla, Apple and Windows push services.
- `isAllowedEndpoint(url, allowlist = DEFAULT_PUSH_SERVICES, extraOrigins = [])`: true for `https:` URLs whose hostname matches
  the allowlist, or whose exact origin is in `extraOrigins`.
- `sendNotification(subscription, payload, { subject, keys, ttl, urgency, timeout = 15000, allowlist, extraOrigins })`
  encrypts and POSTs; resolves to the HTTP status (201 = accepted, 404/410 = expired subscription).
  Non-string payloads are JSON-stringified. Rejects if the endpoint is not allowed, on network errors,
  and with a `TimeoutError` after `timeout` ms. Pass `allowlist: false` to disable the endpoint check (not recommended).

## Security notes

- **SSRF**: subscription endpoints come from clients. Posting to an arbitrary client-supplied URL lets an attacker
  make your server call internal addresses. `sendNotification` therefore refuses anything that is not `https` on a known push
  service by default. Validate with `isAllowedEndpoint` when you accept a subscription too, and only widen the allowlist deliberately.
  `extraOrigins` is meant for local test servers; do not set it in production.
- Payloads are end-to-end encrypted; the push service cannot read them. Keep messages small (the limit is about 4 KB).
- Protect the VAPID private key; anyone holding it can send pushes to your subscribers.
- Redirects: `fetch` follows redirects by default, but the allowlist is checked only on the original endpoint.

## Standards

[RFC 8291 Message Encryption for Web Push](https://www.rfc-editor.org/rfc/rfc8291) ·
[RFC 8292 VAPID](https://www.rfc-editor.org/rfc/rfc8292) ·
[RFC 8188 Encrypted Content-Encoding](https://www.rfc-editor.org/rfc/rfc8188) ·
[RFC 8030 Generic Event Delivery Using HTTP Push](https://www.rfc-editor.org/rfc/rfc8030)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). License: [MIT](LICENSE).
