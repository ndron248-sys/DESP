'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const DESPcrypto = require('../public/desp-crypto.js');

test('AES-GCM message encryption authenticates content and conversation context', async () => {
  const key = await DESPcrypto.generateConversationKey();
  const packet = await DESPcrypto.encryptText(key, 'Привет, DESP!', 'conversation:7');
  assert.equal(await DESPcrypto.decryptText(key, packet, 'conversation:7'), 'Привет, DESP!');
  await assert.rejects(() => DESPcrypto.decryptText(key, packet, 'conversation:8'));
  const altered = {...packet, ciphertext: packet.ciphertext.slice(0,-2)+'AA'};
  await assert.rejects(() => DESPcrypto.decryptText(key, altered, 'conversation:7'));
});

test('ECDH envelope wraps a conversation key only for the target device', async () => {
  const subtle = crypto.webcrypto.subtle;
  const recipient = await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
  const publicJwk = await subtle.exportKey('jwk',recipient.publicKey);
  const conversationKey = await DESPcrypto.generateConversationKey();
  const envelope = await DESPcrypto.wrapKeyForDevice(conversationKey,publicJwk,'conversation:42|device:abc');
  const recovered = await DESPcrypto.unwrapKeyForDevice(envelope,recipient.privateKey,'conversation:42|device:abc');
  const packet = await DESPcrypto.encryptText(conversationKey,'secret','conversation:42');
  assert.equal(await DESPcrypto.decryptText(recovered,packet,'conversation:42'),'secret');
  const second = await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
  const secondPublic = await subtle.exportKey('jwk',second.publicKey);
  const forwarded = await DESPcrypto.wrapKeyForDevice(recovered,secondPublic,'conversation:42|device:second');
  const secondRecovered = await DESPcrypto.unwrapKeyForDevice(forwarded,second.privateKey,'conversation:42|device:second');
  assert.equal(await DESPcrypto.decryptText(secondRecovered,packet,'conversation:42'),'secret');
  await assert.rejects(() => DESPcrypto.unwrapKeyForDevice(envelope,recipient.privateKey,'conversation:42|device:other'));
  const other = await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
  await assert.rejects(() => DESPcrypto.unwrapKeyForDevice(envelope,other.privateKey,'conversation:42|device:abc'));
});

test('encrypted file bytes round-trip and reject tampering', async () => {
  const key = await DESPcrypto.generateConversationKey();
  const original = new TextEncoder().encode('DESP encrypted attachment test');
  const encrypted = await DESPcrypto.encryptBytes(key, original, 'conversation:77');
  const restored = await DESPcrypto.decryptBytes(key, encrypted, 'conversation:77');
  assert.deepEqual(Array.from(restored), Array.from(original));
  const changed = new Uint8Array(encrypted.ciphertext); changed[0] ^= 1;
  await assert.rejects(() => DESPcrypto.decryptBytes(key, {iv:encrypted.iv,ciphertext:changed}, 'conversation:77'));
});


test('recovery backup is encrypted, restores payload, and rejects a wrong passphrase or tampering', async () => {
  const payload = {userId:17,despId:'DESP-ABCD-EF01-2345',keys:[{conversationId:9,key:'test-key-material'}]};
  const backup = await DESPcrypto.createRecoveryBackup(payload,'a-long-user-chosen-passphrase');
  assert.equal(backup.format,'DESP_RECOVERY_BACKUP_V1');
  assert.equal(JSON.stringify(backup).includes('test-key-material'),false);
  assert.deepEqual(await DESPcrypto.openRecoveryBackup(backup,'a-long-user-chosen-passphrase'),payload);
  await assert.rejects(()=>DESPcrypto.openRecoveryBackup(backup,'wrong-passphrase'));
  const tampered={...backup,ciphertext:backup.ciphertext.slice(0,-2)+'AA'};
  await assert.rejects(()=>DESPcrypto.openRecoveryBackup(tampered,'a-long-user-chosen-passphrase'));
});

test('group key epochs isolate new messages while preserving old epoch decryption', async () => {
  const oldKey = await DESPcrypto.generateConversationKey();
  const newKey = await DESPcrypto.generateConversationKey();
  const oldContext = 'conversation:91';
  const newContext = 'conversation:91|epoch:2';
  const oldPacket = await DESPcrypto.encryptText(oldKey, 'До удаления участника', oldContext);
  const newPacket = await DESPcrypto.encryptText(newKey, 'После удаления участника', newContext);
  assert.equal(await DESPcrypto.decryptText(oldKey, oldPacket, oldContext), 'До удаления участника');
  assert.equal(await DESPcrypto.decryptText(newKey, newPacket, newContext), 'После удаления участника');
  await assert.rejects(() => DESPcrypto.decryptText(oldKey, newPacket, newContext));
  await assert.rejects(() => DESPcrypto.decryptText(newKey, oldPacket, oldContext));
});
