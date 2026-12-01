import test from 'node:test';
import assert from 'node:assert/strict';
import { encrypt } from '../src/index.mjs';
import { testSubscription, decrypt } from '../test-support/helpers.mjs';

test('encrypt matches the RFC 8291 Appendix A vector byte for byte', () => {
  // In the RFC, the header (86 octets) and the ciphertext are given separately in base64url.
  const expected = Buffer.concat([
    Buffer.from('DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8', 'base64url'),
    Buffer.from('8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ', 'base64url'),
  ]);
  const actual = encrypt({
    p256dh: 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4', auth: 'BTBZMqHH6r4Tts7J_aSIgg',
  }, 'When I grow up, I want to be a watermelon', { senderPrivateKey: 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw', salt: Buffer.from('DGv6ra1nlYgDCS1FRnbzlw', 'base64url') });
  assert.equal(actual.toString('base64url'), expected.toString('base64url'));
});

test('encrypt round-trips through an independent decrypt, incl. non-ASCII and Buffer payloads', () => {
  const sub = testSubscription('http://x');
  for (const msg of ['hello', 'héllo wörld ✓ 🚀', JSON.stringify({ a: 1 }), '']) {
    assert.equal(decrypt(encrypt(sub.json.keys, msg), sub), msg);
  }
  assert.equal(decrypt(encrypt(sub.json.keys, Buffer.from('bytes')), sub), 'bytes');
});

test('encrypt uses a fresh sender key and salt each call, and the body layout is RFC 8188', () => {
  const sub = testSubscription('http://x');
  const a = encrypt(sub.json.keys, 'same');
  const b = encrypt(sub.json.keys, 'same');
  assert.notDeepEqual(a, b);
  assert.notDeepEqual(a.subarray(0, 16), b.subarray(0, 16));
  assert.equal(a.readUInt32BE(16), 4096);
  assert.equal(a[20], 65);
  assert.equal(a[21], 4); // uncompressed point
  assert.equal(a.length, 16 + 4 + 1 + 65 + 4 + 1 + 16); // salt+rs+idlen+key+plaintext+delimiter+tag
});

test('decrypting with the wrong subscription fails', () => {
  const body = encrypt(testSubscription('http://x').json.keys, 'secret');
  assert.throws(() => decrypt(body, testSubscription('http://x')));
});
