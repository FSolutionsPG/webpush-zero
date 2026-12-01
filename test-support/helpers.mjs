import { createECDH, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';

/** Fake push service: records requests; paths containing "expired" answer 410 (like a dead subscription). */
export async function fakePushService({ delay = 0 } = {}) {
  const received = [];
  const srv = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c)).on('end', () => {
      received.push({ url: req.url, method: req.method, headers: req.headers, body: Buffer.concat(chunks) });
      setTimeout(() => res.writeHead(req.url.includes('expired') ? 410 : 201).end(), delay);
    });
  });
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  return { origin: `http://127.0.0.1:${srv.address().port}`, received, close: () => { srv.closeAllConnections?.(); return new Promise((ok) => srv.close(ok)); } };
}

/** A subscription as a browser would create it, keeping the private side for decryption. */
export function testSubscription(origin, path = '/push/ok') {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  const auth = randomBytes(16);
  return { ecdh, auth, json: { endpoint: `${origin}${path}`, keys: { p256dh: ecdh.getPublicKey().toString('base64url'), auth: auth.toString('base64url') } } };
}

/** The browser side: decrypt an aes128gcm body (RFC 8291) and return the plaintext string. */
export function decrypt(body, { ecdh, auth }) {
  const salt = body.subarray(0, 16);
  const as = body.subarray(21, 21 + body[20]);
  const data = body.subarray(21 + body[20]);
  const ikm = Buffer.from(hkdfSync('sha256', ecdh.computeSecret(as), auth, Buffer.concat([Buffer.from('WebPush: info\0'), ecdh.getPublicKey(), as]), 32));
  const d = createDecipheriv('aes-128-gcm', Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16)),
    Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12)));
  d.setAuthTag(data.subarray(-16));
  const plain = Buffer.concat([d.update(data.subarray(0, -16)), d.final()]);
  return plain.subarray(0, plain.lastIndexOf(2)).toString('utf8');
}
