'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

function verifyDeviceProof({ userId, deviceId, nonce, agreementPublicKey, signingPublicKey, signature }) {
  const keyBinding = `${agreementPublicKey.kty}.${agreementPublicKey.crv}.${agreementPublicKey.x}.${agreementPublicKey.y}|${signingPublicKey.kty}.${signingPublicKey.crv}.${signingPublicKey.x}.${signingPublicKey.y}`;
  const signedText = `DESP_DEVICE_ENROLL_V2|${userId}|${deviceId}|${nonce}|${keyBinding}`;
  const publicKey = crypto.createPublicKey({ key: signingPublicKey, format: 'jwk' });
  return crypto.verify(
    'sha256',
    Buffer.from(signedText, 'utf8'),
    { key: publicKey, dsaEncoding: 'ieee-p1363' },
    Buffer.from(signature, 'base64url')
  );
}

test('browser WebCrypto P-256 proof verifies on the Node server', async () => {
  const subtle = crypto.webcrypto.subtle;
  const pair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const signingPublicKey = await subtle.exportKey('jwk', pair.publicKey);
  const agreementPublicKey = {kty:'EC',crv:'P-256',x:'agreement-x',y:'agreement-y'};
  const userId = 42;
  const deviceId = 'c4a9f6b0-1c2d-4e3f-8a7b-9c0d1e2f3a4b';
  const nonce = crypto.randomBytes(32).toString('base64url');
  const keyBinding = `${agreementPublicKey.kty}.${agreementPublicKey.crv}.${agreementPublicKey.x}.${agreementPublicKey.y}|${signingPublicKey.kty}.${signingPublicKey.crv}.${signingPublicKey.x}.${signingPublicKey.y}`;
  const message = `DESP_DEVICE_ENROLL_V2|${userId}|${deviceId}|${nonce}|${keyBinding}`;
  const signatureBytes = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    pair.privateKey,
    Buffer.from(message, 'utf8')
  );
  const signature = Buffer.from(signatureBytes).toString('base64url');

  assert.equal(verifyDeviceProof({ userId, deviceId, nonce, agreementPublicKey, signingPublicKey, signature }), true);
  assert.equal(verifyDeviceProof({ userId: 43, deviceId, nonce, agreementPublicKey, signingPublicKey, signature }), false);
  assert.equal(verifyDeviceProof({ userId, deviceId, nonce: nonce + 'x', agreementPublicKey, signingPublicKey, signature }), false);
  assert.equal(verifyDeviceProof({ userId, deviceId, nonce, agreementPublicKey: {...agreementPublicKey,x:'attacker-x'}, signingPublicKey, signature }), false);
});
