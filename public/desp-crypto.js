/* DESP cryptographic primitives v1.7.0 — WebCrypto only.
 * Client-side primitives for E2EE messages, files, key envelopes, and recovery backups.
 */
(function (root, factory) {
  const api = factory(root.crypto || (typeof require === 'function' ? require('node:crypto').webcrypto : null));
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.DESPcrypto = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (webcrypto) {
  if (!webcrypto?.subtle) throw new Error('WebCrypto is required');
  const subtle = webcrypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: true });
  const b64u = bytes => {
    let binary = ''; for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
    const b64 = typeof btoa === 'function' ? btoa(binary) : Buffer.from(binary, 'binary').toString('base64');
    return b64.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  };
  const unb64u = value => {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid base64url');
    const b64 = value.replace(/-/g,'+').replace(/_/g,'/');
    const binary = typeof atob === 'function' ? atob(b64) : Buffer.from(b64,'base64').toString('binary');
    return Uint8Array.from(binary, c => c.charCodeAt(0));
  };
  const random = n => webcrypto.getRandomValues(new Uint8Array(n));
  async function generateConversationKey() {
    const raw = random(32);
    try { return await subtle.importKey('raw', raw, {name:'AES-GCM'}, true, ['encrypt','decrypt']); }
    finally { raw.fill(0); }
  }
  async function encryptText(key, plaintext, context) {
    if (typeof plaintext !== 'string' || plaintext.length > 16000) throw new Error('Invalid plaintext');
    const iv = random(12);
    const aad = enc.encode(`DESP_MSG_V1|${String(context)}`);
    const cipher = await subtle.encrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},key,enc.encode(plaintext));
    return {v:1,alg:'A256GCM',iv:b64u(iv),ciphertext:b64u(cipher)};
  }
  async function encryptBytes(key, bytes, context) {
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (data.byteLength > 8 * 1024 * 1024) throw new Error('File exceeds 8 MB');
    const iv = random(12);
    const aad = enc.encode(`DESP_FILE_V1|${String(context)}`);
    const ciphertext = await subtle.encrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},key,data);
    return {iv,ciphertext:new Uint8Array(ciphertext)};
  }
  async function decryptBytes(key, packet, context) {
    const iv = packet.iv instanceof Uint8Array ? packet.iv : new Uint8Array(packet.iv);
    const ciphertext = packet.ciphertext instanceof Uint8Array ? packet.ciphertext : new Uint8Array(packet.ciphertext);
    if (iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > 8 * 1024 * 1024 + 16) throw new Error('Invalid encrypted file');
    const aad = enc.encode(`DESP_FILE_V1|${String(context)}`);
    return new Uint8Array(await subtle.decrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},key,ciphertext));
  }
  async function decryptText(key, packet, context) {
    if (!packet || packet.v !== 1 || packet.alg !== 'A256GCM') throw new Error('Unsupported encrypted message');
    const iv = unb64u(packet.iv), ciphertext = unb64u(packet.ciphertext);
    if (iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > 20000) throw new Error('Invalid encrypted message');
    const aad = enc.encode(`DESP_MSG_V1|${String(context)}`);
    const plain = await subtle.decrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},key,ciphertext);
    return dec.decode(plain);
  }
  async function createRecoveryBackup(payload, passphrase) {
    if (typeof passphrase !== 'string' || passphrase.length < 12 || passphrase.length > 256) throw new Error('Recovery passphrase must be 12–256 characters');
    const salt = random(16), iv = random(12);
    const material = await subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    const key = await subtle.deriveKey({name:'PBKDF2',salt,iterations:310000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt']);
    const plaintext = enc.encode(JSON.stringify({format:'DESP_RECOVERY_V1',createdAt:new Date().toISOString(),payload}));
    const ciphertext = await subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode('DESP_RECOVERY_BACKUP_V1'),tagLength:128},key,plaintext);
    return {format:'DESP_RECOVERY_BACKUP_V1',kdf:'PBKDF2-SHA256',iterations:310000,salt:b64u(salt),iv:b64u(iv),ciphertext:b64u(ciphertext)};
  }
  async function openRecoveryBackup(backup, passphrase) {
    if (!backup || backup.format!=='DESP_RECOVERY_BACKUP_V1' || backup.kdf!=='PBKDF2-SHA256' || backup.iterations!==310000) throw new Error('Unsupported recovery backup');
    if (typeof passphrase !== 'string' || passphrase.length < 12 || passphrase.length > 256) throw new Error('Invalid recovery passphrase');
    const salt=unb64u(backup.salt),iv=unb64u(backup.iv),ciphertext=unb64u(backup.ciphertext);
    if(salt.length!==16||iv.length!==12||ciphertext.length<16||ciphertext.length>2*1024*1024)throw new Error('Invalid recovery backup data');
    const material=await subtle.importKey('raw',enc.encode(passphrase),'PBKDF2',false,['deriveKey']);
    const key=await subtle.deriveKey({name:'PBKDF2',salt,iterations:310000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['decrypt']);
    const plain=await subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode('DESP_RECOVERY_BACKUP_V1'),tagLength:128},key,ciphertext);
    const decoded=JSON.parse(dec.decode(plain));
    if(decoded.format!=='DESP_RECOVERY_V1'||!decoded.payload||!Array.isArray(decoded.payload.keys))throw new Error('Invalid recovery backup contents');
    return decoded.payload;
  }
  async function wrapKeyForDevice(conversationKey, recipientAgreementPublicJwk, context) {
    const ephemeral = await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits','deriveKey']);
    const recipient = await subtle.importKey('jwk',recipientAgreementPublicJwk,{name:'ECDH',namedCurve:'P-256'},false,[]);
    const shared = await subtle.deriveBits({name:'ECDH',public:recipient},ephemeral.privateKey,256);
    const salt = random(32);
    const wrappingKey = await subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
    new Uint8Array(shared).fill(0);
    const aesKey = await subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode(`DESP_KEY_WRAP_V1|${String(context)}`)},wrappingKey,{name:'AES-GCM',length:256},false,['wrapKey']);
    const iv = random(12);
    const aad = enc.encode(`DESP_KEY_ENVELOPE_V1|${String(context)}`);
    const ciphertext = await subtle.wrapKey('raw',conversationKey,aesKey,{name:'AES-GCM',iv,additionalData:aad,tagLength:128});
    return {v:1,alg:'ECDH-P256-HKDF-SHA256+A256GCM',ephemeralPublicKey:await subtle.exportKey('jwk',ephemeral.publicKey),salt:b64u(salt),iv:b64u(iv),ciphertext:b64u(ciphertext)};
  }
  async function unwrapKeyForDevice(envelope, recipientAgreementPrivateKey, context) {
    if (!envelope || envelope.v !== 1 || envelope.alg !== 'ECDH-P256-HKDF-SHA256+A256GCM') throw new Error('Unsupported key envelope');
    const ephemeral = await subtle.importKey('jwk',envelope.ephemeralPublicKey,{name:'ECDH',namedCurve:'P-256'},false,[]);
    const shared = await subtle.deriveBits({name:'ECDH',public:ephemeral},recipientAgreementPrivateKey,256);
    const wrappingKey = await subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
    new Uint8Array(shared).fill(0);
    const salt = unb64u(envelope.salt), iv = unb64u(envelope.iv), ciphertext = unb64u(envelope.ciphertext);
    if (salt.length !== 32 || iv.length !== 12 || ciphertext.length !== 48) throw new Error('Invalid key envelope');
    const aesKey = await subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode(`DESP_KEY_WRAP_V1|${String(context)}`)},wrappingKey,{name:'AES-GCM',length:256},false,['unwrapKey']);
    const aad = enc.encode(`DESP_KEY_ENVELOPE_V1|${String(context)}`);
    return subtle.unwrapKey('raw',ciphertext,aesKey,{name:'AES-GCM',iv,additionalData:aad,tagLength:128},{name:'AES-GCM'},true,['encrypt','decrypt']);
  }
  return Object.freeze({generateConversationKey,encryptText,decryptText,encryptBytes,decryptBytes,createRecoveryBackup,openRecoveryBackup,wrapKeyForDevice,unwrapKeyForDevice});
});
