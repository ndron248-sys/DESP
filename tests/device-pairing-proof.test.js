 'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

test('trusted-device signature approves only the exact pairing request', async () => {
  const subtle = crypto.webcrypto.subtle;
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const publicJwk = await subtle.exportKey('jwk', pair.publicKey);
  const userId = 17;
  const pairingId = 'c4a9f6b0-1c2d-4e3f-8a7b-9c0d1e2f3a4b';
  const deviceId = 'd4a9f6b0-1c2d-4e3f-8a7b-9c0d1e2f3a4b';
  const nonce = crypto.randomBytes(32).toString('base64url');
  const agreement = {kty:'EC',crv:'P-256',x:'agreement-x',y:'agreement-y'};
  const signing = {kty:'EC',crv:'P-256',x:'signing-x',y:'signing-y'};
  const keyBinding = `${agreement.kty}.${agreement.crv}.${agreement.x}.${agreement.y}|${signing.kty}.${signing.crv}.${signing.x}.${signing.y}`;
  const message = `DESP_DEVICE_PAIR_APPROVE_V2|${userId}|${pairingId}|${deviceId}|${nonce}|${keyBinding}`;
  const raw = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, Buffer.from(message));
  const signature = Buffer.from(raw);
  const publicKey = crypto.createPublicKey({ key: publicJwk, format: 'jwk' });
  const verify = (text) => crypto.verify('sha256', Buffer.from(text), { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
  assert.equal(verify(message), true);
  assert.equal(verify(message.replace(deviceId, 'e4a9f6b0-1c2d-4e3f-8a7b-9c0d1e2f3a4b')), false);
  assert.equal(verify(message.replace(pairingId, 'f4a9f6b0-1c2d-4e3f-8a7b-9c0d1e2f3a4b')), false);
  assert.equal(verify(message.replace('agreement-x', 'attacker-x')), false);
});
