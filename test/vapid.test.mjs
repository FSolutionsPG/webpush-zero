import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { mkdtempSync, rmSync, statSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateVapidKeys, loadOrCreateVapidKeys, vapidHeaders } from '../src/index.mjs';

const parse = (h) => {
  const m = /^vapid t=([\w-]+)\.([\w-]+)\.([\w-]+), k=([\w-]+)$/.exec(h);
  assert.ok(m, `bad Authorization header: ${h}`);
  return { head: m[1], body: m[2], sig: m[3], k: m[4], json: (s) => JSON.parse(Buffer.from(s, 'base64url').toString()) };
};

test('generateVapidKeys: public key is a 65-byte uncompressed point matching the private JWK', () => {
  const keys = generateVapidKeys();
  const raw = Buffer.from(keys.publicKey, 'base64url');
  assert.equal(raw.length, 65);
  assert.equal(raw[0], 4);
  assert.equal(keys.privateKey.crv, 'P-256');
  assert.equal(Buffer.from(keys.privateKey.x, 'base64url').compare(raw.subarray(1, 33)), 0);
});

test('vapidHeaders: ES256 signature verifies, aud is the endpoint origin, exp <= 24h', () => {
  const keys = generateVapidKeys();
  const h = vapidHeaders({ endpoint: 'https://fcm.googleapis.com/fcm/send/abc?x=1', subject: 'mailto:ops@example.com', keys });
  const t = parse(h.Authorization);
  assert.equal(t.k, keys.publicKey);
  const header = t.json(t.head);
  const claims = t.json(t.body);
  assert.deepEqual(header, { typ: 'JWT', alg: 'ES256' });
  assert.equal(claims.aud, 'https://fcm.googleapis.com');
  assert.equal(claims.sub, 'mailto:ops@example.com');
  const now = Math.floor(Date.now() / 1000);
  assert.ok(claims.exp > now && claims.exp <= now + 24 * 3600);
  const pub = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: keys.privateKey.x, y: keys.privateKey.y }, format: 'jwk' });
  const sig = Buffer.from(t.sig, 'base64url');
  assert.equal(sig.length, 64);
  assert.ok(verify('sha256', Buffer.from(`${t.head}.${t.body}`), { key: pub, dsaEncoding: 'ieee-p1363' }, sig));
  // A different key must not verify.
  const o = generateVapidKeys().privateKey;
  const other = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: o.x, y: o.y }, format: 'jwk' });
  assert.equal(verify('sha256', Buffer.from(`${t.head}.${t.body}`), { key: other, dsaEncoding: 'ieee-p1363' }, sig), false);
});

test('vapidHeaders: aud keeps the port of non-default origins; defaults and overrides for TTL/urgency', () => {
  const keys = generateVapidKeys();
  const h = vapidHeaders({ endpoint: 'http://127.0.0.1:8080/p', subject: 'https://example.com', keys });
  assert.equal(parse(h.Authorization).json(parse(h.Authorization).body).aud, 'http://127.0.0.1:8080');
  assert.equal(h.TTL, '43200');
  assert.equal(h.Urgency, 'normal');
  assert.equal(h['Content-Encoding'], 'aes128gcm');
  assert.equal(h['Content-Type'], 'application/octet-stream');
  const h2 = vapidHeaders({ endpoint: 'http://127.0.0.1:8080/p', subject: 's', keys, ttl: 60, urgency: 'high' });
  assert.equal(h2.TTL, '60');
  assert.equal(h2.Urgency, 'high');
});

test('loadOrCreateVapidKeys: creates once with mode 0600, then reloads the same keys', () => {
  const dir = mkdtempSync(join(tmpdir(), 'webpush-'));
  try {
    const file = join(dir, 'vapid.json');
    const a = loadOrCreateVapidKeys(file);
    assert.ok(existsSync(file));
    if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.deepEqual(loadOrCreateVapidKeys(file), a);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
