import test from 'node:test';
import assert from 'node:assert/strict';
import { sendNotification, isAllowedEndpoint, DEFAULT_PUSH_SERVICES, generateVapidKeys } from '../src/index.mjs';
import { fakePushService, testSubscription, decrypt } from '../test-support/helpers.mjs';

const keys = generateVapidKeys();
const subject = 'mailto:ops@example.com';

test('sendNotification: end-to-end headers and decryptable body; returns 201', async () => {
  const push = await fakePushService();
  try {
    const sub = testSubscription(push.origin);
    const status = await sendNotification(sub.json, { title: 'Hi', n: 1 }, { subject, keys, extraOrigins: [push.origin] });
    assert.equal(status, 201);
    const [req] = push.received;
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/push/ok');
    assert.match(req.headers.authorization, /^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=[\w-]+$/);
    assert.ok(req.headers.authorization.endsWith(`k=${keys.publicKey}`));
    assert.equal(req.headers['content-encoding'], 'aes128gcm');
    assert.equal(req.headers['content-type'], 'application/octet-stream');
    assert.equal(req.headers.ttl, '43200');
    assert.equal(req.headers.urgency, 'normal');
    assert.deepEqual(JSON.parse(decrypt(req.body, sub)), { title: 'Hi', n: 1 });
  } finally { await push.close(); }
});

test('sendNotification: string payload sent as-is, custom ttl and urgency', async () => {
  const push = await fakePushService();
  try {
    const sub = testSubscription(push.origin);
    await sendNotification(sub.json, 'plain text', { subject, keys, ttl: 90, urgency: 'high', extraOrigins: [push.origin] });
    assert.equal(push.received[0].headers.ttl, '90');
    assert.equal(push.received[0].headers.urgency, 'high');
    assert.equal(decrypt(push.received[0].body, sub), 'plain text');
  } finally { await push.close(); }
});

test('sendNotification: expired subscription surfaces as status 410', async () => {
  const push = await fakePushService();
  try {
    const sub = testSubscription(push.origin, '/push/expired');
    assert.equal(await sendNotification(sub.json, 'x', { subject, keys, extraOrigins: [push.origin] }), 410);
  } finally { await push.close(); }
});

test('sendNotification: refuses endpoints off the allowlist without making a request', async () => {
  const push = await fakePushService();
  try {
    const sub = testSubscription(push.origin);
    await assert.rejects(sendNotification(sub.json, 'x', { subject, keys }), /allowlist/);
    assert.equal(push.received.length, 0);
    // allowlist: false disables the check
    assert.equal(await sendNotification(sub.json, 'x', { subject, keys, allowlist: false }), 201);
  } finally { await push.close(); }
});

test('sendNotification: aborts when the push service is slower than the timeout', async () => {
  const push = await fakePushService({ delay: 1500 });
  try {
    const sub = testSubscription(push.origin);
    const t0 = Date.now();
    await assert.rejects(sendNotification(sub.json, 'x', { subject, keys, timeout: 100, extraOrigins: [push.origin] }), (e) => e.name === 'TimeoutError' || e.name === 'AbortError');
    assert.ok(Date.now() - t0 < 1400);
  } finally { await push.close(); }
});

test('isAllowedEndpoint: accepts the known push services over https', () => {
  for (const u of [
    'https://fcm.googleapis.com/fcm/send/abc', 'https://updates.push.services.mozilla.com/wpush/v2/x',
    'https://push.services.mozilla.com/x', 'https://web.push.apple.com/x', 'https://wns2-par02p.notify.windows.com/w/?token=x',
  ]) assert.equal(isAllowedEndpoint(u), true, u);
});

test('isAllowedEndpoint: rejects http, internal addresses, look-alike hosts and garbage', () => {
  for (const u of [
    'http://fcm.googleapis.com/x', 'http://169.254.169.254/latest', 'https://169.254.169.254/', 'https://example.com/push',
    'https://fcm.googleapis.com.evil.com/x', 'https://evilfcm.googleapis.com/x', 'https://evil-push.services.mozilla.com.attacker.io/',
    'https://user@evil.com/', 'not a url', '', 'file:///etc/passwd',
  ]) assert.equal(isAllowedEndpoint(u), false, u);
});

test('isAllowedEndpoint: custom allowlist replaces the default; extraOrigins match the exact origin only', () => {
  assert.equal(isAllowedEndpoint('https://push.example.org/x', [/^push\.example\.org$/]), true);
  assert.equal(isAllowedEndpoint('https://fcm.googleapis.com/x', [/^push\.example\.org$/]), false);
  assert.equal(isAllowedEndpoint('http://127.0.0.1:9/x', DEFAULT_PUSH_SERVICES, ['http://127.0.0.1:9']), true);
  assert.equal(isAllowedEndpoint('http://127.0.0.1:10/x', DEFAULT_PUSH_SERVICES, ['http://127.0.0.1:9']), false);
});
