// Zero-dependency Web Push sender (node:crypto + global fetch only).
// Payload encryption: RFC 8291 (aes128gcm). Sender authentication: VAPID, RFC 8292.
// The payload is end-to-end encrypted: the push service cannot read it.
import { createECDH, createPrivateKey, generateKeyPairSync, hkdfSync, randomBytes, createCipheriv, sign } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

/**
 * @typedef {object} PushKeys
 * @property {string} p256dh Client public key (base64url, 65-byte uncompressed P-256 point).
 * @property {string} auth Client auth secret (base64url, 16 bytes).
 */
/**
 * @typedef {object} PushSubscription
 * @property {string} endpoint
 * @property {PushKeys} keys
 */
/**
 * @typedef {object} VapidKeys
 * @property {JsonWebKey} privateKey Private key as a JWK.
 * @property {string} publicKey Public key, base64url of the uncompressed point
 *   (the `applicationServerKey` for `pushManager.subscribe`).
 */

const b64u = (b) => Buffer.from(b).toString('base64url');
const deB64u = (s) => Buffer.from(String(s), 'base64url');

/**
 * Encrypt a message for a subscription (RFC 8291 sections 3-4). The sender key and salt are
 * generated on every call; only tests should pin them (to compare with the RFC Appendix A vector).
 * @param {PushKeys} keys Subscription keys.
 * @param {string | Uint8Array} payload Plaintext.
 * @param {{ senderPrivateKey?: string | null, salt?: Uint8Array }} [options]
 *   `senderPrivateKey`: raw 32-byte P-256 private key, base64url. `salt`: 16 bytes.
 * @returns {Buffer} Complete aes128gcm request body (header + ciphertext).
 */
export function encrypt({ p256dh, auth }, payload, { senderPrivateKey = null, salt = randomBytes(16) } = {}) {
  const ua = deB64u(p256dh);
  const ecdh = createECDH('prime256v1');
  if (senderPrivateKey) ecdh.setPrivateKey(deB64u(senderPrivateKey)); else ecdh.generateKeys();
  const as = ecdh.getPublicKey(); // 65 octets, uncompressed
  const ikm = Buffer.from(hkdfSync('sha256', ecdh.computeSecret(ua), deB64u(auth), Buffer.concat([Buffer.from('WebPush: info\0'), ua, as]), 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));
  const c = createCipheriv('aes-128-gcm', cek, nonce);
  const encrypted = Buffer.concat([c.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([as.length]), as, encrypted]);
}

/**
 * Generate a fresh VAPID key pair (ECDSA P-256).
 * @returns {VapidKeys}
 */
export function generateVapidKeys() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  return { privateKey: privateKey.export({ format: 'jwk' }), publicKey: b64u(Buffer.concat([Buffer.from([4]), deB64u(x), deB64u(y)])) };
}

/**
 * Load VAPID keys from a JSON file, or create and save them (mode 0600) on first use.
 * Keep the file out of version control.
 * @param {string} file
 * @returns {VapidKeys}
 */
export function loadOrCreateVapidKeys(file) {
  if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'));
  const keys = generateVapidKeys();
  writeFileSync(file, JSON.stringify(keys), { mode: 0o600 });
  return keys;
}

/**
 * Build the request headers for a push message, including the VAPID `Authorization` header.
 * The JWT is valid for 12 hours.
 * @param {object} args
 * @param {string} args.endpoint Subscription endpoint URL (its origin becomes the JWT `aud`).
 * @param {string} args.subject Contact for the push service: `mailto:` or `https:` URL.
 * @param {VapidKeys} args.keys
 * @param {number} [args.ttl=43200] Seconds the push service may hold the message.
 * @param {'very-low' | 'low' | 'normal' | 'high'} [args.urgency='normal']
 * @returns {Record<string, string>}
 */
export function vapidHeaders({ endpoint, subject, keys, ttl = 43200, urgency = 'normal' }) {
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const body = b64u(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject }));
  const signature = sign('sha256', Buffer.from(`${head}.${body}`), { key: createPrivateKey({ key: keys.privateKey, format: 'jwk' }), dsaEncoding: 'ieee-p1363' });
  return {
    TTL: String(ttl),
    Urgency: urgency,
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    Authorization: `vapid t=${head}.${body}.${b64u(signature)}, k=${keys.publicKey}`,
  };
}

/**
 * Hostname patterns of the well-known push services (FCM, Mozilla, Apple, Windows).
 * @type {RegExp[]}
 */
export const DEFAULT_PUSH_SERVICES = [/^fcm\.googleapis\.com$/, /(^|\.)push\.services\.mozilla\.com$/, /\.push\.apple\.com$/, /\.notify\.windows\.com$/];

/**
 * Whether it is safe to POST to this endpoint: an https URL whose hostname matches the allowlist,
 * or whose origin is listed in `extraOrigins` (meant for local test servers).
 * @param {string} url
 * @param {RegExp[]} [allowlist] Hostname patterns; defaults to {@link DEFAULT_PUSH_SERVICES}.
 * @param {string[]} [extraOrigins] Exact origins (e.g. `http://127.0.0.1:8080`) accepted as well.
 * @returns {boolean}
 */
export function isAllowedEndpoint(url, allowlist = DEFAULT_PUSH_SERVICES, extraOrigins = []) {
  try {
    const u = new URL(url);
    return (u.protocol === 'https:' && allowlist.some((r) => r.test(u.hostname))) || extraOrigins.includes(u.origin);
  } catch { return false; }
}

/**
 * Encrypt and send a push message.
 * @param {PushSubscription} subscription
 * @param {unknown} payload Strings and byte arrays are sent as-is; anything else is JSON-stringified.
 * @param {object} options
 * @param {string} options.subject VAPID contact (`mailto:` or `https:` URL).
 * @param {VapidKeys} options.keys
 * @param {number} [options.ttl=43200]
 * @param {'very-low' | 'low' | 'normal' | 'high'} [options.urgency='normal']
 * @param {number} [options.timeout=15000] Milliseconds before the request is aborted.
 * @param {RegExp[] | false} [options.allowlist] Hostname allowlist (default {@link DEFAULT_PUSH_SERVICES});
 *   `false` disables the check (not recommended).
 * @param {string[]} [options.extraOrigins] Additional exact origins to accept (tests).
 * @returns {Promise<number>} HTTP status of the push service (201 = delivered; 404 or 410 = subscription expired).
 * @throws {Error} If the endpoint is not allowed, or on network error / timeout.
 */
export async function sendNotification(subscription, payload, { subject, keys, ttl = 43200, urgency = 'normal', timeout = 15000, allowlist, extraOrigins = [] } = {}) {
  if (allowlist !== false && !isAllowedEndpoint(subscription.endpoint, allowlist, extraOrigins)) {
    throw new Error('Push endpoint is not on the allowlist');
  }
  const text = typeof payload === 'string' || payload instanceof Uint8Array ? payload : JSON.stringify(payload);
  const r = await fetch(subscription.endpoint, {
    method: 'POST',
    headers: vapidHeaders({ endpoint: subscription.endpoint, subject, keys, ttl, urgency }),
    body: encrypt(subscription.keys, text),
    signal: AbortSignal.timeout(timeout),
  });
  return r.status;
}
