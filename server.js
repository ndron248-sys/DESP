require('dotenv').config();
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const multer = require('multer');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { Server } = require('socket.io');
const QRCode = require('qrcode');

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('JWT_SECRET is required and must be at least 32 characters. Set it in the environment.');
  process.exit(1);
}
const DATA_DIR = path.resolve(process.env.DATA_DIR || './data');
const UPLOAD_DIR = path.resolve(process.env.UPLOAD_DIR || './uploads');
// Encrypted chat attachments are stored outside the publicly served avatar directory.
const PRIVATE_UPLOAD_DIR = path.resolve(process.env.PRIVATE_UPLOAD_DIR || './private_uploads');
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const privateRelativeToPublic = path.relative(UPLOAD_DIR, PRIVATE_UPLOAD_DIR);
if (!privateRelativeToPublic || (!privateRelativeToPublic.startsWith('..' + path.sep) && privateRelativeToPublic !== '..' && !path.isAbsolute(privateRelativeToPublic))) {
  throw new Error('PRIVATE_UPLOAD_DIR must be outside the publicly served UPLOAD_DIR');
}
fs.mkdirSync(PRIVATE_UPLOAD_DIR, { recursive: true, mode: 0o700 });
try { fs.chmodSync(PRIVATE_UPLOAD_DIR, 0o700); } catch {}

const db = new Database(path.join(DATA_DIR, 'desp.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 display_name TEXT NOT NULL,
 password_hash TEXT NOT NULL,
 avatar TEXT,
 bio TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS conversations (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 type TEXT NOT NULL CHECK(type IN ('direct','group')),
 title TEXT,
 created_by INTEGER NOT NULL REFERENCES users(id),
 key_epoch INTEGER NOT NULL DEFAULT 1,
 rotation_owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS members (
 conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 joined_at TEXT NOT NULL DEFAULT (datetime('now')),
 last_read_message_id INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(conversation_id,user_id)
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 sender_id INTEGER NOT NULL REFERENCES users(id),
 body TEXT NOT NULL DEFAULT '',
 attachment TEXT,
 reply_to INTEGER REFERENCES messages(id) ON DELETE SET NULL,
 key_epoch INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id,id);
CREATE INDEX IF NOT EXISTS idx_members_user ON members(user_id,conversation_id);
`);

// Safe, additive migrations for existing DESP installations.
const userColumns = new Set(db.prepare('PRAGMA table_info(users)').all().map(c => c.name));
if (!userColumns.has('desp_id')) db.exec('ALTER TABLE users ADD COLUMN desp_id TEXT');
const makeDespId = () => {
  const b = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `DESP-${b.slice(0,4)}-${b.slice(4,8)}-${b.slice(8,12)}-${b.slice(12,16)}`;
};
const uniqueDespId = () => { let value; do { value=makeDespId(); } while (db.prepare('SELECT 1 FROM users WHERE desp_id=?').get(value)); return value; };
const missingIds = db.prepare("SELECT id FROM users WHERE desp_id IS NULL OR desp_id = ''").all();
const setDespId = db.prepare('UPDATE users SET desp_id=? WHERE id=?');
const assignIds = db.transaction(rows => rows.forEach(row => {
  setDespId.run(uniqueDespId(), row.id);
}));
assignIds(missingIds);
db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_desp_id ON users(desp_id);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT 'Устройство',
  agreement_public_key TEXT NOT NULL,
  signing_public_key TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id, revoked_at);
CREATE TABLE IF NOT EXISTS device_pairings (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  requester_device_id TEXT NOT NULL,
  label TEXT NOT NULL,
  agreement_public_key TEXT NOT NULL,
  signing_public_key TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  nonce TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','expired')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_pairings_user ON device_pairings(user_id, status, expires_at);
CREATE TABLE IF NOT EXISTS conversation_key_envelopes (
 conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 sender_user_id INTEGER NOT NULL REFERENCES users(id),
 envelope_json TEXT NOT NULL,
 key_epoch INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT (datetime('now')),
 PRIMARY KEY(conversation_id,device_id)
);
CREATE INDEX IF NOT EXISTS idx_key_envelopes_device ON conversation_key_envelopes(device_id,conversation_id);
CREATE TABLE IF NOT EXISTS encrypted_files (
 id TEXT PRIMARY KEY,
 conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
 uploaded_by INTEGER NOT NULL REFERENCES users(id),
 message_id INTEGER UNIQUE REFERENCES messages(id) ON DELETE SET NULL,
 size INTEGER NOT NULL,
 key_epoch INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_encrypted_files_chat ON encrypted_files(conversation_id,message_id);`);

// Additive E2EE epoch migrations. Existing messages and envelopes belong to epoch 1.
for (const [table, column] of [['conversations','key_epoch'],['conversations','rotation_owner_user_id'],['messages','key_epoch'],['conversation_key_envelopes','key_epoch'],['encrypted_files','key_epoch']]) {
  const columns = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name));
  if (!columns.has(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} INTEGER NOT NULL DEFAULT 1`);
}

const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);
const allowed = (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(cors({ origin: (origin, cb) => {
  if (!origin || !allowed.length || allowed.includes(origin)) return cb(null, true);
  return cb(new Error('Origin not allowed'));
}, credentials: true }));
app.use(express.json({ limit: '12mb' }));
// Never expose encrypted attachment blobs through the public avatar URL namespace.
app.use('/uploads', (req, res, next) => {
  if (path.basename(decodeURIComponent(req.path)).toLowerCase().endsWith('.enc')) return res.sendStatus(404);
  next();
});
app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '7d', immutable: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));
const io = new Server(server, { cors: { origin: allowed.length ? allowed : true, credentials: true }, maxHttpBufferSize: 1e6 });

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
    filename: (_req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + path.extname(file.originalname).toLowerCase().slice(0, 8))
  }),
  limits: { fileSize: 8 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => cb(null, /^(image\/(jpeg|png|webp|gif)|application\/pdf)$/.test(file.mimetype))
});
const encryptedUpload = multer({storage:multer.memoryStorage(),limits:{fileSize:8*1024*1024+16,files:1}});
const uploadRateLimit = rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false});
// Move existing v1.6.0 ciphertext blobs out of the public uploads directory.
try {
  const oldAttachments = db.prepare('SELECT id,conversation_id,sender_id,attachment FROM messages WHERE attachment IS NOT NULL').all();
  const addMigratedFile = db.prepare('INSERT OR IGNORE INTO encrypted_files(id,conversation_id,uploaded_by,message_id,size) VALUES(?,?,?,?,?)');
  for (const message of oldAttachments) {
    try {
      const descriptor = JSON.parse(message.attachment);
      if (!/^[a-f0-9]{40}$/.test(descriptor.fileId)) continue;
      const fileId = descriptor.fileId;
      const privatePath = path.join(PRIVATE_UPLOAD_DIR,fileId+'.enc');
      const publicPath = path.join(UPLOAD_DIR,fileId+'.enc');
      if (!fs.existsSync(privatePath) && fs.existsSync(publicPath)) fs.renameSync(publicPath,privatePath);
      if (fs.existsSync(privatePath)) {
        const stat = fs.statSync(privatePath);
        addMigratedFile.run(fileId,message.conversation_id,message.sender_id,message.id,stat.size);
      }
    } catch (e) { console.warn('Legacy encrypted attachment migration skipped:',e.message); }
  }
} catch (e) { console.warn('Legacy encrypted attachment migration skipped:',e.message); }
// Remove abandoned uploads older than one day (e.g. user closed the tab before sending).
try {
  const stale = db.prepare("SELECT id FROM encrypted_files WHERE message_id IS NULL AND created_at < datetime('now','-1 day')").all();
  const removeStale = db.transaction(rows => rows.forEach(row => {
    try { fs.unlinkSync(path.join(PRIVATE_UPLOAD_DIR, row.id + '.enc')); } catch {}
    db.prepare('DELETE FROM encrypted_files WHERE id=?').run(row.id);
  }));
  removeStale(stale);
} catch (e) { console.warn('Encrypted upload cleanup skipped:', e.message); }

const publicUser = u => ({ id: u.id, despId: u.desp_id, username: u.username, name: u.display_name, avatar: u.avatar, bio: u.bio });
const tokenFor = u => jwt.sign({ sub: u.id }, JWT_SECRET, { expiresIn: '30d', issuer: 'desp' });
function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'desp' });
    req.userId = Number(payload.sub);
    req.deviceId = typeof payload.did === 'string' ? payload.did : null;
    if (req.deviceId) {
      const activeDevice = db.prepare('SELECT 1 FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL').get(req.deviceId, req.userId);
      if (!activeDevice) return res.status(401).json({ error: 'Это устройство отключено. Войдите и подключите его заново.' });
    } else {
      const allowedBeforeEnrollment = (req.path === '/api/me' && req.method === 'GET') || req.path.startsWith('/api/devices') || req.path.startsWith('/api/device-pairings');
      if (!allowedBeforeEnrollment) return res.status(403).json({ error: 'Сначала подтвердите это устройство в DESP.' });
    }
    next();
  } catch { res.status(401).json({ error: 'Требуется войти в аккаунт' }); }
}
function getUser(id) { return db.prepare('SELECT * FROM users WHERE id=?').get(id); }
function isMember(conversationId, userId) { return !!db.prepare('SELECT 1 FROM members WHERE conversation_id=? AND user_id=?').get(conversationId, userId); }
function chatSummary(conversationId, userId) {
  const c = db.prepare('SELECT * FROM conversations WHERE id=?').get(conversationId);
  if (!c || !isMember(c.id, userId)) return null;
  const members = db.prepare(`SELECT u.id,u.username,u.display_name,u.avatar FROM members m JOIN users u ON u.id=m.user_id WHERE m.conversation_id=?`).all(c.id);
  const other = members.find(m => m.id !== userId);
  const last = db.prepare(`SELECT m.id,m.body,m.attachment,m.created_at,u.id AS sender_id,u.display_name AS sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.id DESC LIMIT 1`).get(c.id);
  const read = db.prepare('SELECT last_read_message_id FROM members WHERE conversation_id=? AND user_id=?').get(c.id,userId);
  const unread = db.prepare('SELECT COUNT(*) AS n FROM messages WHERE conversation_id=? AND id>? AND sender_id<>?').get(c.id, read.last_read_message_id, userId).n;
  return { id:c.id, type:c.type, createdBy:c.created_by, keyEpoch:c.key_epoch, title:c.type==='group'?c.title:(other?.display_name || 'Удалённый пользователь'), username:c.type==='direct'?(other?.username || ''):'', avatar:c.type==='direct'?(other?.avatar || null):null, members, lastMessage:last?{id:last.id,text:'Зашифрованное сообщение',attachment:null,time:last.created_at,senderId:last.sender_id,senderName:last.sender_name}:null, unread };
}
function messageView(m) {
  return { id:m.id, conversationId:m.conversation_id, senderId:m.sender_id, senderName:m.sender_name, senderUsername:m.sender_username, text:m.body, attachment:m.attachment, replyTo:m.reply_to, replyText:m.reply_text || null, keyEpoch:m.key_epoch || 1, time:m.created_at };
}
const messageSelect = `SELECT m.*,u.display_name AS sender_name,u.username AS sender_username,r.body AS reply_text FROM messages m JOIN users u ON u.id=m.sender_id LEFT JOIN messages r ON r.id=m.reply_to`;

app.get('/api/health', (_req,res)=>res.json({ok:true,service:'DESP'}));
app.post('/api/auth/register', async (req,res) => {
  try {
    let username = String(req.body.username || '').trim().replace(/^@/,'').toLowerCase();
    const name = String(req.body.name || '').trim();
    const password = String(req.body.password || '');
    if (!/^[a-z0-9_]{3,24}$/.test(username)) return res.status(400).json({error:'Ник: 3–24 символа, латиница, цифры и _'});
    if (name.length < 2 || name.length > 40) return res.status(400).json({error:'Имя должно содержать от 2 до 40 символов'});
    if (password.length < 8 || password.length > 72) return res.status(400).json({error:'Пароль должен быть не короче 8 символов'});
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare('INSERT INTO users(username,display_name,password_hash,desp_id) VALUES(?,?,?,?)').run(username,name,hash,uniqueDespId());
    const u = getUser(result.lastInsertRowid);
    res.status(201).json({token:tokenFor(u),user:publicUser(u)});
  } catch(e) { if (String(e).includes('UNIQUE')) return res.status(409).json({error:'Этот @ник уже занят'}); console.error(e); res.status(500).json({error:'Не удалось создать аккаунт'}); }
});
app.post('/api/auth/login', async (req,res) => {
  const username = String(req.body.username || '').trim().replace(/^@/,'').toLowerCase();
  const password = String(req.body.password || '');
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!u || !(await bcrypt.compare(password,u.password_hash))) return res.status(401).json({error:'Неверный ник или пароль'});
  res.json({token:tokenFor(u),user:publicUser(u)});
});
app.get('/api/me', auth, (req,res)=>{ const u=getUser(req.userId); if(!u) return res.status(401).json({error:'Аккаунт не найден'}); res.json({user:publicUser(u)}); });
const deviceChallenges = new Map();
const DEVICE_CHALLENGE_TTL_MS = 2 * 60 * 1000;
app.post('/api/devices/challenge', auth, rateLimit({windowMs:15*60*1000,limit:60,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  const id=String(req.body.deviceId||'');
  if(!/^[a-f0-9-]{36}$/i.test(id)) return res.status(400).json({error:'Некорректный идентификатор устройства'});
  const challengeId=crypto.randomBytes(18).toString('base64url');
  const nonce=crypto.randomBytes(32).toString('base64url');
  deviceChallenges.set(challengeId,{userId:Number(req.userId),deviceId:id,nonce,expiresAt:Date.now()+DEVICE_CHALLENGE_TTL_MS});
  for(const [key,value] of deviceChallenges) if(value.expiresAt<Date.now()) deviceChallenges.delete(key);
  const alreadyRegistered = !!db.prepare('SELECT 1 FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL').get(id, req.userId);
  const activeCount = db.prepare('SELECT COUNT(*) AS n FROM devices WHERE user_id=? AND revoked_at IS NULL').get(req.userId).n;
  res.json({challengeId,nonce,requiresApproval:!alreadyRegistered && activeCount>0});
});
app.get('/api/devices', auth, (req,res)=>{
  const devices=db.prepare(`SELECT id,label,agreement_public_key,signing_public_key,created_at,last_seen_at FROM devices WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at`).all(req.userId);
  res.json({devices});
});
app.delete('/api/devices/:id', auth, rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  const target=String(req.params.id||'');
  if(!/^[a-f0-9-]{36}$/i.test(target)) return res.status(400).json({error:'Некорректный идентификатор устройства'});
  if(target===req.deviceId) return res.status(400).json({error:'Нельзя отключить устройство, с которого выполнен запрос'});
  const device=db.prepare('SELECT id FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL').get(target,req.userId);
  if(!device) return res.status(404).json({error:'Активное устройство не найдено'});
  const affected=db.prepare('SELECT DISTINCT conversation_id FROM conversation_key_envelopes WHERE device_id=?').all(target).map(x=>x.conversation_id);
  const revoke=db.transaction(()=>{
    for(const conversationId of affected){
      db.prepare('UPDATE conversations SET key_epoch=key_epoch+1,rotation_owner_user_id=? WHERE id=?').run(req.userId,conversationId);
      db.prepare('DELETE FROM conversation_key_envelopes WHERE conversation_id=?').run(conversationId);
    }
    db.prepare('DELETE FROM conversation_key_envelopes WHERE device_id=?').run(target);
    db.prepare("UPDATE devices SET revoked_at=datetime('now') WHERE id=? AND user_id=? AND revoked_at IS NULL").run(target,req.userId);
  });
  revoke();
  for(const socket of io.sockets.sockets.values()) if(socket.deviceId===target) socket.disconnect(true);
  for(const conversationId of affected) io.to('chat:'+conversationId).emit('chat:key-rotated',{conversationId,keyRotationReason:'device-revoked'});
  res.json({ok:true,revokedDeviceId:target,rotatedChats:affected.length});
});
app.post('/api/devices', auth, (req,res)=>{
  const id=String(req.body.id||'');
  const label=String(req.body.label||'Устройство').trim().slice(0,80)||'Устройство';
  const agreement=req.body.agreementPublicKey, signing=req.body.signingPublicKey;
  const challengeId=String(req.body.challengeId||'');
  const signatureText=String(req.body.proofSignature||'');
  const validKey=k=>k&&typeof k==='object'&&k.kty==='EC'&&k.crv==='P-256'&&typeof k.x==='string'&&typeof k.y==='string'&&k.x.length<=100&&k.y.length<=100;
  if(!/^[a-f0-9-]{36}$/i.test(id)||!validKey(agreement)||!validKey(signing)||! /^[A-Za-z0-9_-]{20,40}$/.test(challengeId)||! /^[A-Za-z0-9_-]{80,100}$/.test(signatureText)) return res.status(400).json({error:'Некорректные данные устройства или публичных ключей'});
  const challenge=deviceChallenges.get(challengeId);
  deviceChallenges.delete(challengeId);
  if(!challenge||challenge.expiresAt<Date.now()||challenge.userId!==Number(req.userId)||challenge.deviceId!==id) return res.status(400).json({error:'Проверка устройства истекла или недействительна. Повторите попытку.'});
  try {
    const keyBinding=`${agreement.kty}.${agreement.crv}.${agreement.x}.${agreement.y}|${signing.kty}.${signing.crv}.${signing.x}.${signing.y}`;
    const signedText=`DESP_DEVICE_ENROLL_V2|${req.userId}|${id}|${challenge.nonce}|${keyBinding}`;
    const publicKey=crypto.createPublicKey({key:signing,format:'jwk'});
    const signature=Buffer.from(signatureText,'base64url');
    const verified=crypto.verify('sha256',Buffer.from(signedText,'utf8'),{key:publicKey,dsaEncoding:'ieee-p1363'},signature);
    if(!verified) return res.status(401).json({error:'Не удалось подтвердить владение приватным ключом устройства'});
  } catch { return res.status(400).json({error:'Некорректный ключ или подпись устройства'}); }
  const existing=db.prepare('SELECT user_id,agreement_public_key,signing_public_key,revoked_at FROM devices WHERE id=?').get(id);
  if(existing&&existing.user_id!==req.userId) return res.status(409).json({error:'Идентификатор устройства уже используется'});
  if(existing) {
    if(existing.revoked_at) return res.status(403).json({error:'Это устройство было отключено. Создайте новую регистрацию устройства.'});
    const samePublicKey=(stored,current)=>{const a=JSON.parse(stored);return a.kty===current.kty&&a.crv===current.crv&&a.x===current.x&&a.y===current.y;};
    const sameAgreement=samePublicKey(existing.agreement_public_key,agreement);
    const sameSigning=samePublicKey(existing.signing_public_key,signing);
    if(!sameAgreement||!sameSigning) return res.status(409).json({error:'Ключи зарегистрированного устройства нельзя заменить. Используйте новое устройство.'});
    db.prepare(`UPDATE devices SET label=?,last_seen_at=datetime('now') WHERE id=? AND user_id=?`).run(label,id,req.userId);
    return res.json({ok:true,deviceId:id,existing:true,token:jwt.sign({sub:req.userId,did:id},JWT_SECRET,{expiresIn:'30d',issuer:'desp'})});
  }
  db.prepare(`INSERT INTO devices(id,user_id,label,agreement_public_key,signing_public_key,last_seen_at,revoked_at)
    VALUES(?,?,?,?,?,datetime('now'),NULL)`).run(id,req.userId,label,JSON.stringify(agreement),JSON.stringify(signing));
  res.status(201).json({ok:true,deviceId:id,existing:false,token:jwt.sign({sub:req.userId,did:id},JWT_SECRET,{expiresIn:'30d',issuer:'desp'})});
});

const PAIRING_TTL_MS = 5 * 60 * 1000;
function safeSecretMatch(storedHash, secret) {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9_-]{40,50}$/.test(secret)) return false;
  const supplied = crypto.createHash('sha256').update(secret).digest();
  const stored = Buffer.from(storedHash, 'hex');
  return stored.length === supplied.length && crypto.timingSafeEqual(stored, supplied);
}
function getPairingForUser(id, userId, secret) {
  const pairing = db.prepare('SELECT * FROM device_pairings WHERE id=? AND user_id=?').get(id, userId);
  if (!pairing || !safeSecretMatch(pairing.secret_hash, secret)) return null;
  if (pairing.status === 'pending' && Date.parse(pairing.expires_at.replace(' ', 'T') + 'Z') < Date.now()) {
    db.prepare("UPDATE device_pairings SET status='expired' WHERE id=? AND status='pending'").run(id);
    pairing.status = 'expired';
  }
  return pairing;
}
app.post('/api/device-pairings', auth, rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  const id=String(req.body.deviceId||'');
  const label=String(req.body.label||'Новое устройство').trim().slice(0,80)||'Новое устройство';
  const agreement=req.body.agreementPublicKey, signing=req.body.signingPublicKey;
  const validKey=k=>k&&typeof k==='object'&&k.kty==='EC'&&k.crv==='P-256'&&typeof k.x==='string'&&typeof k.y==='string'&&k.x.length<=100&&k.y.length<=100;
  if(!/^[a-f0-9-]{36}$/i.test(id)||!validKey(agreement)||!validKey(signing)) return res.status(400).json({error:'Некорректные данные нового устройства'});
  if(db.prepare('SELECT 1 FROM devices WHERE id=?').get(id)) return res.status(409).json({error:'Этот идентификатор устройства уже зарегистрирован. Обновите страницу и повторите.'});
  const activeCount=db.prepare('SELECT COUNT(*) AS n FROM devices WHERE user_id=? AND revoked_at IS NULL').get(req.userId).n;
  if(!activeCount) return res.status(409).json({error:'Нет доверенного устройства для подтверждения. Повторите регистрацию устройства.'});
  const pendingCount=db.prepare("SELECT COUNT(*) AS n FROM device_pairings WHERE user_id=? AND status='pending' AND expires_at>datetime('now')").get(req.userId).n;
  if(pendingCount>=5) return res.status(429).json({error:'Слишком много ожидающих запросов. Попробуйте позже.'});
  db.prepare("UPDATE device_pairings SET status='expired' WHERE user_id=? AND status='pending' AND expires_at<=datetime('now')").run(req.userId);
  db.prepare("UPDATE device_pairings SET status='expired' WHERE user_id=? AND requester_device_id=? AND status='pending'").run(req.userId,id);
  const pairingId=crypto.randomUUID();
  const secret=crypto.randomBytes(32).toString('base64url');
  const nonce=crypto.randomBytes(32).toString('base64url');
  const expiresAt=new Date(Date.now()+PAIRING_TTL_MS).toISOString().replace('T',' ').slice(0,19);
  db.prepare(`INSERT INTO device_pairings(id,user_id,requester_device_id,label,agreement_public_key,signing_public_key,secret_hash,nonce,expires_at)
    VALUES(?,?,?,?,?,?,?,?,?)`).run(pairingId,req.userId,id,label,JSON.stringify(agreement),JSON.stringify(signing),crypto.createHash('sha256').update(secret).digest('hex'),nonce,expiresAt);
  res.status(201).json({pairingId,secret,expiresAt});
});
app.get('/api/device-pairings/:id/qr', auth, async (req,res)=>{
  try {
    res.set('Cache-Control','no-store');
    const pairing=getPairingForUser(req.params.id,req.userId,req.query.secret);
    if(!pairing||pairing.status!=='pending') return res.status(404).json({error:'Запрос на подключение не найден или истёк'});
    const origin=String(process.env.PUBLIC_URL||req.get('origin')||`${req.protocol}://${req.get('host')}`).replace(/\/$/,'');
    const url=new URL('/',origin);url.searchParams.set('pair',pairing.id);url.searchParams.set('secret',String(req.query.secret));
    const dataUrl=await QRCode.toDataURL(url.toString(),{errorCorrectionLevel:'M',margin:2,width:260});
    res.json({dataUrl});
  } catch(e) { console.error('Pairing QR error:',e);res.status(500).json({error:'Не удалось создать QR-код'}); }
});
app.get('/api/device-pairings/:id/status', auth, (req,res)=>{
  res.set('Cache-Control','no-store');
  const pairing=getPairingForUser(req.params.id,req.userId,req.query.secret);
  if(!pairing) return res.status(404).json({error:'Запрос на подключение не найден'});
  res.json({status:pairing.status,expiresAt:pairing.expires_at});
});
app.get('/api/device-pairings/:id', auth, (req,res)=>{
  if(!req.deviceId) return res.status(403).json({error:'Подтверждать устройства может только доверенное устройство'});
  const pairing=getPairingForUser(req.params.id,req.userId,req.query.secret);
  if(!pairing||pairing.status!=='pending') return res.status(404).json({error:'Запрос на подключение не найден или истёк'});
  res.json({pairingId:pairing.id,deviceId:pairing.requester_device_id,label:pairing.label,nonce:pairing.nonce,agreementPublicKey:JSON.parse(pairing.agreement_public_key),signingPublicKey:JSON.parse(pairing.signing_public_key),expiresAt:pairing.expires_at});
});
app.post('/api/device-pairings/:id/approve', auth, rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  if(!req.deviceId) return res.status(403).json({error:'Подтверждать устройства может только доверенное устройство'});
  const pairing=getPairingForUser(req.params.id,req.userId,req.body.secret);
  if(!pairing||pairing.status!=='pending') return res.status(404).json({error:'Запрос на подключение не найден или истёк'});
  if(pairing.requester_device_id===req.deviceId) return res.status(403).json({error:'Нельзя подтвердить устройство с него самого'});
  const approver=db.prepare('SELECT signing_public_key FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL').get(req.deviceId,req.userId);
  if(!approver) return res.status(403).json({error:'Текущее устройство не является доверенным'});
  const a=JSON.parse(pairing.agreement_public_key), s=JSON.parse(pairing.signing_public_key);
  const keyBinding=`${a.kty}.${a.crv}.${a.x}.${a.y}|${s.kty}.${s.crv}.${s.x}.${s.y}`;
  const signatureText=`DESP_DEVICE_PAIR_APPROVE_V2|${req.userId}|${pairing.id}|${pairing.requester_device_id}|${pairing.nonce}|${keyBinding}`;
  try {
    const publicKey=crypto.createPublicKey({key:JSON.parse(approver.signing_public_key),format:'jwk'});
    const signature=Buffer.from(String(req.body.proofSignature||''),'base64url');
    const verified=crypto.verify('sha256',Buffer.from(signatureText,'utf8'),{key:publicKey,dsaEncoding:'ieee-p1363'},signature);
    if(!verified) return res.status(401).json({error:'Подпись доверенного устройства не прошла проверку'});
  } catch { return res.status(400).json({error:'Некорректная подпись подтверждения'}); }
  const approve=db.transaction(()=>{
    const current=db.prepare("SELECT status FROM device_pairings WHERE id=? AND user_id=?").get(pairing.id,req.userId);
    if(!current||current.status!=='pending') return false;
    db.prepare(`INSERT INTO devices(id,user_id,label,agreement_public_key,signing_public_key,last_seen_at,revoked_at)
      VALUES(?,?,?,?,?,datetime('now'),NULL)`).run(pairing.requester_device_id,req.userId,pairing.label,pairing.agreement_public_key,pairing.signing_public_key);
    db.prepare("UPDATE device_pairings SET status='approved',approved_by=?,approved_at=datetime('now') WHERE id=? AND status='pending'").run(req.deviceId,pairing.id);
    return true;
  });
  try { if(!approve()) return res.status(409).json({error:'Запрос уже обработан'}); }
  catch(e) { if(String(e).includes('UNIQUE')) return res.status(409).json({error:'Устройство уже зарегистрировано'}); throw e; }
  res.json({ok:true,status:'approved'});
});


app.patch('/api/me', auth, (req,res)=>{
  const name=String(req.body.name || '').trim(); const bio=String(req.body.bio || '').slice(0,160);
  if(name.length<2 || name.length>40) return res.status(400).json({error:'Имя должно содержать от 2 до 40 символов'});
  db.prepare('UPDATE users SET display_name=?,bio=? WHERE id=?').run(name,bio,req.userId);
  res.json({user:publicUser(getUser(req.userId))});
});
app.post('/api/me/avatar', auth, upload.single('file'), (req,res)=>{
  if(!req.file) return res.status(400).json({error:'Выберите изображение или PDF (до 8 МБ)'});
  const url='/uploads/'+req.file.filename; db.prepare('UPDATE users SET avatar=? WHERE id=?').run(url,req.userId); res.json({avatar:url,user:publicUser(getUser(req.userId))});
});
app.get('/api/users/search', auth, (req,res)=>{
  const q=String(req.query.q||'').trim().replace(/^@/,''); if(q.length<2) return res.json({users:[]});
  const users=db.prepare(`SELECT id,desp_id,username,display_name,avatar FROM users WHERE id<>? AND (username LIKE ? OR display_name LIKE ? OR desp_id LIKE ?) ORDER BY username LIMIT 20`).all(req.userId,`%${q}%`,`%${q}%`,`%${q.toUpperCase()}%`);
  res.json({users:users.map(u=>({id:u.id,despId:u.desp_id,username:u.username,name:u.display_name,avatar:u.avatar}))});
});
app.get('/api/chats', auth, (req,res)=>{
  const ids=db.prepare('SELECT conversation_id FROM members WHERE user_id=?').all(req.userId);
  res.json({chats:ids.map(x=>chatSummary(x.conversation_id,req.userId)).filter(Boolean).sort((a,b)=>(b.lastMessage?.id||0)-(a.lastMessage?.id||0))});
});
app.post('/api/chats/direct', auth, (req,res)=>{
  const username=String(req.body.username||'').trim().replace(/^@/,'').toLowerCase();
  const target=db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if(!target) return res.status(404).json({error:'Пользователь не найден'});
  if(target.id===req.userId) return res.status(400).json({error:'Нельзя создать диалог с самим собой'});
  let c=db.prepare(`SELECT c.id FROM conversations c JOIN members a ON a.conversation_id=c.id AND a.user_id=? JOIN members b ON b.conversation_id=c.id AND b.user_id=? WHERE c.type='direct' LIMIT 1`).get(req.userId,target.id);
  if(!c) {
    const create=db.transaction(()=>{const r=db.prepare("INSERT INTO conversations(type,created_by) VALUES('direct',?)").run(req.userId); const id=r.lastInsertRowid; const ins=db.prepare('INSERT INTO members(conversation_id,user_id) VALUES(?,?)'); ins.run(id,req.userId); ins.run(id,target.id); return id;});
    c={id:create()};
  }
  io.to('user:'+target.id).emit('chat:added',{conversationId:c.id});
  res.json({chat:chatSummary(c.id,req.userId)});
});
app.post('/api/chats/group', auth, (req,res)=>{
  const title=String(req.body.title||'').trim(); const ids=[...new Set((Array.isArray(req.body.userIds)?req.body.userIds:[]).map(Number).filter(Number.isInteger))].filter(id=>id!==req.userId);
  if(title.length<2||title.length>60) return res.status(400).json({error:'Название группы: от 2 до 60 символов'});
  if(ids.length>99) return res.status(400).json({error:'В группе может быть до 100 участников'});
  const valid=ids.length?db.prepare(`SELECT id FROM users WHERE id IN (${ids.map(()=>'?').join(',')})`).all(...ids):[];
  const create=db.transaction(()=>{const r=db.prepare("INSERT INTO conversations(type,title,created_by) VALUES('group',?,?)").run(title,req.userId); const id=r.lastInsertRowid; const ins=db.prepare('INSERT INTO members(conversation_id,user_id) VALUES(?,?)'); ins.run(id,req.userId); valid.forEach(u=>ins.run(id,u.id)); return id;});
  const id=create(); valid.forEach(u=>io.to('user:'+u.id).emit('chat:added',{conversationId:id})); res.status(201).json({chat:chatSummary(id,req.userId)});
});
// Group membership changes are restricted to the group creator. Removing a member advances
// the key epoch and deletes current envelopes; remaining members must establish fresh envelopes.
app.delete('/api/chats/:id/members/:userId', auth, rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  const id=Number(req.params.id), targetId=Number(req.params.userId);
  const chat=db.prepare('SELECT id,type,created_by,key_epoch FROM conversations WHERE id=?').get(id);
  if(!chat || chat.type!=='group') return res.status(404).json({error:'Группа не найдена'});
  if(chat.created_by!==req.userId) return res.status(403).json({error:'Удалять участников может только создатель группы'});
  if(!Number.isSafeInteger(targetId)||targetId===req.userId) return res.status(400).json({error:'Нельзя удалить создателя группы'});
  if(!isMember(id,targetId)) return res.status(404).json({error:'Участник не найден в этой группе'});
  const nextEpoch=chat.key_epoch+1;
  const remove=db.transaction(()=>{
    db.prepare('DELETE FROM members WHERE conversation_id=? AND user_id=?').run(id,targetId);
    db.prepare('UPDATE conversations SET key_epoch=?,rotation_owner_user_id=? WHERE id=?').run(nextEpoch,req.userId,id);
    db.prepare('DELETE FROM conversation_key_envelopes WHERE conversation_id=?').run(id);
  });
  remove();
  for(const socket of io.sockets.sockets.values()) if(socket.userId===targetId) { socket.leave('chat:'+id); socket.emit('chat:removed',{conversationId:id}); }
  io.to('chat:'+id).emit('chat:key-rotated',{conversationId:id,keyEpoch:nextEpoch});
  res.json({ok:true,keyEpoch:nextEpoch,chat:chatSummary(id,req.userId)});
});

// E2EE key distribution: the server stores only public device metadata and encrypted key envelopes.
app.get('/api/chats/:id/crypto/devices', auth, (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  const devices=db.prepare(`SELECT d.id,d.user_id,d.agreement_public_key,d.signing_public_key,CASE WHEN e.device_id IS NULL THEN 0 ELSE 1 END AS has_envelope FROM devices d JOIN members m ON m.user_id=d.user_id LEFT JOIN conversation_key_envelopes e ON e.conversation_id=m.conversation_id AND e.device_id=d.id WHERE m.conversation_id=? AND d.revoked_at IS NULL ORDER BY d.user_id,d.created_at`).all(id);
  const hasAny=!!db.prepare('SELECT 1 FROM conversation_key_envelopes WHERE conversation_id=? AND key_epoch=(SELECT key_epoch FROM conversations WHERE id=?) LIMIT 1').get(id,id);
  const epoch=db.prepare('SELECT key_epoch FROM conversations WHERE id=?').get(id).key_epoch;
  res.set('Cache-Control','no-store'); res.json({epoch,devices:devices.map(d=>({id:d.id,userId:d.user_id,agreementPublicKey:JSON.parse(d.agreement_public_key),signingPublicKey:JSON.parse(d.signing_public_key),hasEnvelope:!!d.has_envelope})),hasAny});
});
app.get('/api/chats/:id/crypto/envelope', auth, (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  if(!req.deviceId) return res.status(403).json({error:'Требуется подтверждённое устройство'});
  const row=db.prepare('SELECT envelope_json,key_epoch FROM conversation_key_envelopes WHERE conversation_id=? AND device_id=?').get(id,req.deviceId);
  res.set('Cache-Control','no-store'); res.json({envelope:row?JSON.parse(row.envelope_json):null,epoch:row?.key_epoch||null});
});
app.post('/api/chats/:id/crypto/envelopes', auth, rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  if(!req.deviceId) return res.status(403).json({error:'Требуется подтверждённое устройство'});
  const epoch=Number(req.body.epoch); const currentEpoch=db.prepare('SELECT key_epoch FROM conversations WHERE id=?').get(id)?.key_epoch;
  if(!Number.isSafeInteger(epoch)||epoch!==currentEpoch) return res.status(409).json({error:'Эпоха ключей изменилась. Обнови чат и повтори попытку.'});
  const envelopes=Array.isArray(req.body.envelopes)?req.body.envelopes:[];
  if(!envelopes.length||envelopes.length>100) return res.status(400).json({error:'Некорректный список ключей'});
  const allowed=new Set(db.prepare(`SELECT d.id FROM devices d JOIN members m ON m.user_id=d.user_id WHERE m.conversation_id=? AND d.revoked_at IS NULL`).all(id).map(x=>x.id));
  const envelopeCount=db.prepare('SELECT COUNT(*) AS n FROM conversation_key_envelopes WHERE conversation_id=? AND key_epoch=?').get(id,epoch).n;
  const ownEnvelope=!!db.prepare('SELECT 1 FROM conversation_key_envelopes WHERE conversation_id=? AND device_id=? AND key_epoch=?').get(id,req.deviceId,epoch);
  const conversation=db.prepare('SELECT created_by,rotation_owner_user_id FROM conversations WHERE id=?').get(id);
  if(envelopeCount===0 && conversation.created_by!==req.userId && conversation.rotation_owner_user_id!==req.userId) return res.status(403).json({error:'Создать новую эпоху ключей может создатель группы или пользователь, инициировавший отзыв устройства.'});
  if(envelopeCount>0 && !ownEnvelope) return res.status(403).json({error:'Только устройство, уже имеющее ключ чата, может передавать его новым устройствам.'});
  const valid=[];
  for(const item of envelopes){
    if(!item||!allowed.has(String(item.deviceId))||!item.envelope||item.envelope.v!==1||item.envelope.alg!=='ECDH-P256-HKDF-SHA256+A256GCM'||typeof item.envelope.ciphertext!=='string'||item.envelope.ciphertext.length>2000) return res.status(400).json({error:'Некорректный конверт ключа устройства'});
    valid.push([id,String(item.deviceId),req.userId,JSON.stringify(item.envelope),epoch]);
  }
  const insert=db.prepare('INSERT OR IGNORE INTO conversation_key_envelopes(conversation_id,device_id,sender_user_id,envelope_json,key_epoch) VALUES(?,?,?,?,?)');
  const tx=db.transaction(rows=>rows.forEach(row=>insert.run(...row))); tx(valid);
  const count=db.prepare('SELECT COUNT(*) AS n FROM conversation_key_envelopes WHERE conversation_id=? AND key_epoch=?').get(id,epoch).n;
  if(count>0)db.prepare('UPDATE conversations SET rotation_owner_user_id=NULL WHERE id=? AND key_epoch=? AND rotation_owner_user_id=?').run(id,epoch,req.userId);
  io.to('chat:'+id).emit('chat:key-ready',{conversationId:id,epoch});
  res.status(201).json({ok:true,stored:valid.length,totalEnvelopes:count});
});

app.get('/api/chats/:id/messages', auth, (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  const before=Number(req.query.before)||Number.MAX_SAFE_INTEGER;
  const rows=db.prepare(`${messageSelect} WHERE m.conversation_id=? AND m.id<? ORDER BY m.id DESC LIMIT 60`).all(id,before).reverse();
  res.json({messages:rows.map(messageView)});
});
app.post('/api/chats/:id/messages', auth, (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  const body=String(req.body.text||'').trim(); const attachment=req.body.attachment?String(req.body.attachment):null; const replyTo=req.body.replyTo?Number(req.body.replyTo):null;
  const currentEpoch=db.prepare('SELECT key_epoch FROM conversations WHERE id=?').get(id).key_epoch;
  if(!body && !attachment) return res.status(400).json({error:'Пустое сообщение'});
  if(!req.deviceId||!db.prepare('SELECT 1 FROM conversation_key_envelopes WHERE conversation_id=? AND device_id=? AND key_epoch=?').get(id,req.deviceId,currentEpoch)) return res.status(403).json({error:'На этом устройстве ещё нет актуального ключа шифрования данного чата'});
  if(body.length>24000) return res.status(400).json({error:'Зашифрованное сообщение слишком большое'});
  let packet=null; if(body){try{packet=JSON.parse(body)}catch{return res.status(400).json({error:'Сообщение должно содержать зашифрованный пакет'});}}
  if(body && (packet?.v!==1||packet?.alg!=='A256GCM'||typeof packet.iv!=='string'||typeof packet.ciphertext!=='string')) return res.status(400).json({error:'Неверный формат E2EE-пакета'});
  let attachmentFileId=null;
  if(attachment){try{const a=JSON.parse(attachment);if(!/^[a-f0-9]{40}$/.test(a.fileId)||!a.metaPacket||a.metaPacket.v!==1||a.metaPacket.alg!=='A256GCM'||typeof a.iv!=='string')throw new Error();attachmentFileId=a.fileId;}catch{return res.status(400).json({error:'Некорректное зашифрованное вложение'});}
    const stored=db.prepare('SELECT id,key_epoch FROM encrypted_files WHERE id=? AND conversation_id=? AND uploaded_by=? AND message_id IS NULL').get(attachmentFileId,id,req.userId);
    if(!stored)return res.status(400).json({error:'Загруженный файл не найден или уже прикреплён'});
    if(Number(stored.key_epoch)!==currentEpoch)return res.status(409).json({error:'Ключ группы изменился во время загрузки. Загрузи файл заново.'});
  }
  if(replyTo && !db.prepare('SELECT 1 FROM messages WHERE id=? AND conversation_id=?').get(replyTo,id)) return res.status(400).json({error:'Сообщение для ответа не найдено'});
  const r=db.prepare('INSERT INTO messages(conversation_id,sender_id,body,attachment,reply_to,key_epoch) VALUES(?,?,?,?,?,?)').run(id,req.userId,body,attachment,replyTo,currentEpoch);
  if(attachmentFileId)db.prepare('UPDATE encrypted_files SET message_id=? WHERE id=? AND conversation_id=?').run(r.lastInsertRowid,attachmentFileId,id);
  const m=messageView(db.prepare(`${messageSelect} WHERE m.id=?`).get(r.lastInsertRowid));
  io.to('chat:'+id).emit('message:new',m);
  res.status(201).json({message:m});
});
app.post('/api/chats/:id/upload', auth, uploadRateLimit, encryptedUpload.single('file'), (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  const currentEpoch=db.prepare('SELECT key_epoch FROM conversations WHERE id=?').get(id)?.key_epoch;
  if(!req.deviceId||!db.prepare('SELECT 1 FROM conversation_key_envelopes WHERE conversation_id=? AND device_id=? AND key_epoch=?').get(id,req.deviceId,currentEpoch)) return res.status(403).json({error:'На этом устройстве нет актуального ключа чата'});
  if(!req.file||!req.file.buffer||req.file.size<16||req.file.size>8*1024*1024+16) return res.status(400).json({error:'Не получен корректный зашифрованный файл'});
  const fileId=crypto.randomBytes(20).toString('hex');
  const filePath=path.join(PRIVATE_UPLOAD_DIR,fileId+'.enc');
  try {
    fs.writeFileSync(filePath,req.file.buffer,{flag:'wx',mode:0o600});
    db.prepare('INSERT INTO encrypted_files(id,conversation_id,uploaded_by,size,key_epoch) VALUES(?,?,?,?,?)').run(fileId,id,req.userId,req.file.size,currentEpoch);
  } catch (e) {
    try { fs.unlinkSync(filePath); } catch {}
    console.error('Encrypted upload failed:',e.message);
    return res.status(500).json({error:'Не удалось сохранить зашифрованный файл'});
  }
  res.status(201).json({fileId,size:req.file.size});
});
app.get('/api/chats/:id/files/:fileId', auth, (req,res)=>{
  const id=Number(req.params.id), fileId=String(req.params.fileId||'');
  if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  if(!/^[a-f0-9]{40}$/.test(fileId)) return res.status(400).json({error:'Некорректный идентификатор файла'});
  const row=db.prepare('SELECT size FROM encrypted_files WHERE id=? AND conversation_id=? AND message_id IS NOT NULL').get(fileId,id);
  let filePath=path.join(PRIVATE_UPLOAD_DIR,fileId+'.enc'), size=row?.size;
  if(!row){
    // Backward compatibility: v1.6.0 stored encrypted blobs in the public uploads folder.
    const legacy=db.prepare('SELECT attachment FROM messages WHERE conversation_id=? AND attachment IS NOT NULL').all(id)
      .some(m=>{try{return JSON.parse(m.attachment).fileId===fileId}catch{return false}});
    filePath=path.join(UPLOAD_DIR,fileId+'.enc');
    if(!legacy||!fs.existsSync(filePath)) return res.status(404).json({error:'Файл не найден'});
    size=fs.statSync(filePath).size;
  } else if(!fs.existsSync(filePath)) return res.status(404).json({error:'Файл не найден'});
  res.set({'Content-Type':'application/octet-stream','Content-Length':String(size),'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Content-Disposition':'attachment; filename=\"encrypted.bin\"'}); res.sendFile(filePath);
});
/* Legacy upload handler intentionally disabled to prevent plaintext attachment storage.
app.post('/api/chats/:id/upload', auth, upload.single('file'), (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа к этому чату'});
  if(!req.file) return res.status(400).json({error:'Файл не поддерживается или превышает 8 МБ'});
  res.json({url:'/uploads/'+req.file.filename,name:req.file.originalname,mime:req.file.mimetype});
});
*/
app.post('/api/chats/:id/read', auth, (req,res)=>{
  const id=Number(req.params.id); if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа'});
  const last=db.prepare('SELECT COALESCE(MAX(id),0) AS id FROM messages WHERE conversation_id=?').get(id).id;
  db.prepare('UPDATE members SET last_read_message_id=? WHERE conversation_id=? AND user_id=?').run(last,id,req.userId);
  io.to('chat:'+id).emit('chat:read',{conversationId:id,userId:req.userId,lastReadMessageId:last}); res.json({ok:true});
});
app.delete('/api/chats/:id/messages/:messageId', auth, (req,res)=>{
  const id=Number(req.params.id), mid=Number(req.params.messageId);
  if(!isMember(id,req.userId)) return res.status(403).json({error:'Нет доступа'});
  const existing=db.prepare('SELECT attachment FROM messages WHERE id=? AND conversation_id=? AND sender_id=?').get(mid,id,req.userId);
  if(!existing) return res.status(404).json({error:'Сообщение не найдено или принадлежит другому пользователю'});
  let fileId=null; if(existing.attachment){try{fileId=JSON.parse(existing.attachment).fileId;}catch{}}
  const remove=db.transaction(()=>{
    db.prepare('DELETE FROM messages WHERE id=? AND conversation_id=? AND sender_id=?').run(mid,id,req.userId);
    if(fileId)db.prepare('DELETE FROM encrypted_files WHERE id=? AND conversation_id=?').run(fileId,id);
  });
  remove();
  if(fileId){for(const dir of [PRIVATE_UPLOAD_DIR,UPLOAD_DIR]){try{fs.unlinkSync(path.join(dir,fileId+'.enc'));}catch{}}}
  io.to('chat:'+id).emit('message:deleted',{conversationId:id,messageId:mid}); res.json({ok:true});
});

const online = new Map();
io.use((socket,next)=>{try{const token=socket.handshake.auth?.token; const p=jwt.verify(token,JWT_SECRET,{issuer:'desp'}); const deviceId=typeof p.did==='string'?p.did:''; if(!deviceId||!db.prepare('SELECT 1 FROM devices WHERE id=? AND user_id=? AND revoked_at IS NULL').get(deviceId,Number(p.sub))) return next(new Error('Сначала подтвердите устройство')); socket.userId=Number(p.sub); socket.deviceId=deviceId; next();}catch{next(new Error('Необходима авторизация'));}});
io.on('connection', socket=>{
  const userId=socket.userId; const set=online.get(userId)||new Set(); set.add(socket.id); online.set(userId,set);
  socket.join('user:'+userId); io.emit('presence',{userId,online:true});
  db.prepare('SELECT conversation_id FROM members WHERE user_id=?').all(userId).forEach(x=>socket.join('chat:'+x.conversation_id));
  socket.on('join-chat', data=>{const id=Number(data?.conversationId); if(isMember(id,userId)) socket.join('chat:'+id);});
  socket.on('typing', data=>{const id=Number(data?.conversationId); if(isMember(id,userId)) socket.to('chat:'+id).emit('typing',{conversationId:id,userId,typing:!!data.typing});});
  socket.on('disconnect',()=>{const s=online.get(userId); if(s){s.delete(socket.id); if(!s.size){online.delete(userId);io.emit('presence',{userId,online:false});}}});
});

app.get('*', (req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
server.listen(PORT,'0.0.0.0',()=>console.log(`DESP server listening on :${PORT}`));
