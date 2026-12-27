const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const express = require('express');
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const cors = require('cors');
const mongoose = require('mongoose');
const multer = require('multer');
const nodemailer = require('nodemailer');
const { WebSocketServer } = require('ws');

const app = express();
if (process.env.TRUST_PROXY) {
  const tp = String(process.env.TRUST_PROXY).trim();
  app.set('trust proxy', /^\d+$/.test(tp) ? Number(tp) : tp === 'true' ? true : tp === 'false' ? false : tp);
}
app.disable('x-powered-by');
const server = http.createServer(app);
const wss = new WebSocketServer({ server, maxPayload: 16 * 1024, perMessageDeflate: false });

const PORT = process.env.PORT || 3000;
const MONGODB_URI = String(process.env.MONGODB_URI || '').trim();
if (!MONGODB_URI) {
  console.error('MONGODB_URI is not configured; server startup aborted.');
  process.exit(1);
}

const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

process.on('unhandledRejection', (err) => console.error('Unhandled rejection:', err && err.message ? err.message : err));

app.use(cors());
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

function wrapAsyncRouteHandler(handler) {
  if (Array.isArray(handler)) return handler.map(wrapAsyncRouteHandler);
  if (typeof handler !== 'function' || handler.constructor.name !== 'AsyncFunction') return handler;
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

for (const method of ['get', 'post', 'put', 'patch', 'delete', 'all']) {
  const registerRoute = app[method].bind(app);
  app[method] = (...args) => {
    const routePath = args[0];
    if (typeof routePath !== 'string' && !Array.isArray(routePath) && !(routePath instanceof RegExp)) return registerRoute(...args);
    return registerRoute(routePath, ...args.slice(1).map(wrapAsyncRouteHandler));
  };
}

// Block direct static access to server source, env, package files, and raw admin.html
const BLOCKED_PATHS = /^\/(server\.js|server_2\.js|admin\.html|\.env[^/]*|package(-lock)?\.json|node_modules|\.git)(\/|$)/i;
app.use((req, res, next) => (BLOCKED_PATHS.test(req.path) ? res.status(404).end() : next()));
app.use('/uploads', async (req, res, next) => {
  try {
    const relativePath = decodeURIComponent(req.path).replace(/^\/+/, '');
    if (!relativePath || relativePath.includes('/') || relativePath.includes('\\')) return res.status(404).end();
    const filename = path.basename(relativePath);
    if (filename !== relativePath || !/^\d+-[a-f0-9]{8}\.(png|jpe?g|gif|webp|pdf)$/i.test(filename)) return res.status(404).end();
    const fileUrl = `/uploads/${filename}`;
    const st = await getState();
    const includesFile = (value) => value === fileUrl;
    const isAvatar = (st.clients || []).some((client) => includesFile(client.avatar));
    const isSensitive = !isAvatar || (st.clients || []).some((client) =>
      Object.values(client.kycDocs || {}).some(includesFile) ||
      (client.payoutMethods || []).some((method) => includesFile(method.ownershipProofUrl))
    ) || (st.deposits || []).some((deposit) => includesFile(deposit.slipUrl)) ||
      (st.chat || []).some((message) => includesFile(message.attachmentUrl));
    if (!isSensitive) return next();

    const session = getSession(tokenFromReq(req));
    if (!session) return res.status(404).end();
    if (session.type !== 'admin') {
      const client = (st.clients || []).find((entry) => entry.id === session.id);
      const ownsFile = client && (
        includesFile(client.avatar) ||
        Object.values(client.kycDocs || {}).some(includesFile) ||
        (client.payoutMethods || []).some((method) => includesFile(method.ownershipProofUrl)) ||
        (st.deposits || []).some((deposit) => deposit.userId === client.id && includesFile(deposit.slipUrl)) ||
        (st.chat || []).some((message) => message.userId === client.id && includesFile(message.attachmentUrl))
      );
      if (!ownsFile) return res.status(404).end();
    }
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (path.extname(filename).toLowerCase() === '.pdf') res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    next();
  } catch (err) {
    next(err);
  }
});
app.use('/uploads', express.static(UPLOADS_DIR, {
  dotfiles: 'deny',
  setHeaders: (res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-store');
  }
}));
const LANDING_ASSETS_DIR = path.join(__dirname, 'assets', 'Upload');
app.use('/assets/Upload', express.static(LANDING_ASSETS_DIR, {
  dotfiles: 'deny',
  setHeaders: (res, filePath) => {
    const filename = path.basename(filePath);
    if (filename === 'hero-intro.mp4') res.setHeader('Content-Type', 'video/mp4');
    if (filename === 'hero-intro-poster.jpeg') res.setHeader('Content-Type', 'image/jpeg');
    res.setHeader('X-Content-Type-Options', 'nosniff');
  }
}));
app.use(express.static(__dirname, { dotfiles: 'deny', setHeaders: (res) => res.setHeader('X-Content-Type-Options', 'nosniff') }));

const UPLOAD_MIME_EXTENSIONS = {
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/gif': '.gif',
  'image/webp': '.webp',
  'application/pdf': '.pdf'
};
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
  filename: (_req, file, cb) => {
    const ext = UPLOAD_MIME_EXTENSIONS[String(file.mimetype || '').toLowerCase()];
    cb(null, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}${ext}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024, files: 4 },
  fileFilter: (_req, file, cb) => {
    const mime = String(file.mimetype || '').toLowerCase();
    const expectedExt = UPLOAD_MIME_EXTENSIONS[mime];
    if (!expectedExt) {
      const error = new Error('Only PNG, JPEG, GIF, WebP, or PDF files are allowed');
      error.status = 400;
      return cb(error);
    }
    const originalExt = path.extname(file.originalname || '').toLowerCase();
    const compatibleExts = expectedExt === '.jpg' ? ['.jpg', '.jpeg'] : [expectedExt];
    if (originalExt && !compatibleExts.includes(originalExt)) {
      const error = new Error('File extension does not match its content type');
      error.status = 400;
      return cb(error);
    }
    cb(null, true);
  }
});

function getRequestFiles(req) {
  if (req.file) return [req.file];
  if (!req.files) return [];
  return Array.isArray(req.files) ? req.files : Object.values(req.files).flat();
}

function uploadMatchesMime(file) {
  let fd;
  try {
    fd = fs.openSync(file.path, 'r');
    const header = Buffer.alloc(12);
    const bytesRead = fs.readSync(fd, header, 0, header.length, 0);
    const mime = String(file.mimetype || '').toLowerCase();
    if (mime === 'image/png') return bytesRead >= 8 && header.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
    if (mime === 'image/jpeg') return bytesRead >= 3 && header[0] === 255 && header[1] === 216 && header[2] === 255;
    if (mime === 'image/gif') return header.subarray(0, 6).toString('ascii').match(/^GIF8[79]a$/) !== null;
    if (mime === 'image/webp') return bytesRead >= 12 && header.subarray(0, 4).toString('ascii') === 'RIFF' && header.subarray(8, 12).toString('ascii') === 'WEBP';
    if (mime === 'application/pdf') return bytesRead >= 5 && header.subarray(0, 5).toString('ascii') === '%PDF-';
    return false;
  } catch (_err) {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function validateUploadedFiles(req, _res, next) {
  const files = getRequestFiles(req);
  const imagesOnly = req.path === '/api/kyc/submit' || req.path === '/api/profile/avatar';
  const invalid = files.some((file) => (imagesOnly && !String(file.mimetype || '').startsWith('image/')) || !uploadMatchesMime(file));
  if (!invalid) return next();
  for (const file of files) {
    try { fs.unlinkSync(file.path); }
    catch (err) { if (err.code !== 'ENOENT') console.error('Rejected upload cleanup failed:', err.message); }
  }
  const error = new Error('Uploaded file content is invalid or does not match the allowed file type');
  error.status = 400;
  next(error);
}

let mailTransporter = null;
if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
  mailTransporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: Number(process.env.SMTP_PORT || 587) === 465,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}

// ==================== SECURITY HELPERS ====================
const otpStore = new Map();
const candleCache = new Map();
const CANDLE_CACHE_MAX = 200;

function cacheCandles(key, candles) {
  if (candleCache.has(key)) candleCache.delete(key);
  candleCache.set(key, candles);
  while (candleCache.size > CANDLE_CACHE_MAX) {
    const oldest = candleCache.keys().next().value;
    candleCache.delete(oldest);
  }
}

const sessions = new Map();
const attemptsMap = new Map();
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;

// Email-only OTP: dev echo disabled unless explicitly ALLOW_DEV_OTP=1 outside production
const ALLOW_DEV_OTP = process.env.ALLOW_DEV_OTP
  ? String(process.env.ALLOW_DEV_OTP).trim() === '1'
  : process.env.NODE_ENV !== 'production';

// Serialize local mutations; Mongo revision checks reject stale writes from other workers.
let stateLock = Promise.resolve();
function withStateLock(fn) {
  const next = stateLock.then(fn, fn);
  stateLock = next.catch(() => {});
  return next;
}

function istStamp(d) {
  const date = d instanceof Date ? d : new Date(d === undefined ? Date.now() : d);
  if (isNaN(date.getTime())) return '';
  return date.toLocaleString('en-IN', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit', hour12: false
  }) + ' IST';
}

function makeId(prefix) {
  return `${prefix}-${Date.now()}${crypto.randomInt(100, 999)}`;
}

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(String(pw), salt, 64).toString('hex');
  return `scrypt$${salt}$${h}`;
}

function verifyPassword(stored, input) {
  stored = String(stored || '');
  input = String(input || '');
  if (!stored) return false;
  if (stored.startsWith('scrypt$')) {
    try {
      const [, salt, h] = stored.split('$');
      if (!salt || !h) return false;
      const calc = crypto.scryptSync(input, salt, 64);
      const ref = Buffer.from(h, 'hex');
      return ref.length === calc.length && crypto.timingSafeEqual(ref, calc);
    } catch (_e) {
      return false;
    }
  }
  const a = Buffer.from(stored);
  const b = Buffer.from(input);
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

function tooManyAttempts(key, max = 10, windowMs = ATTEMPT_WINDOW_MS) {
  const now = Date.now();
  const list = (attemptsMap.get(key) || []).filter((t) => now - t < windowMs);
  list.push(now);
  attemptsMap.set(key, list);
  return list.length > max;
}

function sweepInMemoryStores() {
  const now = Date.now();
  for (const [token, sess] of sessions) if (now > sess.exp) sessions.delete(token);
  for (const [email, rec] of otpStore) if (now > rec.expiresAt) otpStore.delete(email);
  for (const [key, list] of attemptsMap) {
    const fresh = list.filter((t) => now - t < ATTEMPT_WINDOW_MS);
    if (fresh.length) attemptsMap.set(key, fresh); else attemptsMap.delete(key);
  }
}
const sweepTimer = setInterval(sweepInMemoryStores, 10 * 60 * 1000);
if (sweepTimer.unref) sweepTimer.unref();

function createSession(type, id) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { type, id, exp: Date.now() + 12 * 60 * 60 * 1000 });
  return token;
}

function getSession(token) {
  if (!token) return null;
  const s = sessions.get(token);
  if (!s) return null;
  if (Date.now() > s.exp) {
    sessions.delete(token);
    return null;
  }
  return s;
}

function tokenFromReq(req) {
  const h = String(req.headers.authorization || '');
  if (h.startsWith('Bearer ')) return h.slice(7).trim();
  return String(req.query?.token || '');
}

function requireUser(req, res, next) {
  const s = getSession(tokenFromReq(req));
  if (!s || s.type !== 'user') return res.status(401).json({ ok: false, error: 'Please sign in again' });
  req.session = s;
  next();
}

function requireAdmin(req, res, next) {
  const s = getSession(tokenFromReq(req));
  if (!s || s.type !== 'admin') return res.status(401).json({ ok: false, error: 'Admin authentication required' });
  req.session = s;
  next();
}

function requireAnySession(req, res, next) {
  const s = getSession(tokenFromReq(req));
  if (!s) return res.status(401).json({ ok: false, error: 'Please sign in again' });
  req.session = s;
  next();
}

function userOk(res, st, session) {
  return res.json({ ok: true, state: viewFor(st, session) });
}

function adminOk(res, st) {
  return res.json({ ok: true, state: viewFor(st, { type: 'admin', id: 'ADMIN' }) });
}

function checkOtp(email, code) {
  const rec = otpStore.get(email);
  if (!rec) return false;
  if (Date.now() > rec.expiresAt) {
    otpStore.delete(email);
    return false;
  }
  if (rec.code === String(code || '').trim()) return true;
  rec.attempts = (rec.attempts || 0) + 1;
  if (rec.attempts >= 5) otpStore.delete(email);
  return false;
}

function safeClient(c) {
  const { passwordHash, ...rest } = c;
  return rest;
}

function str(v, max = 500) {
  return String(v == null ? '' : v).trim().slice(0, max);
}

// ==================== DEFAULT DATA ====================
const YAHOO_TICKER_MAP = {
  'EUR/USD': 'EURUSD=X',
  'GBP/USD': 'GBPUSD=X',
  'USD/JPY': 'JPY=X',
  'AUD/USD': 'AUDUSD=X',
  'USD/CAD': 'CAD=X',
  'USD/CHF': 'CHF=X',
  'NZD/USD': 'NZDUSD=X',
  'EUR/GBP': 'EURGBP=X',
  'EUR/JPY': 'EURJPY=X',
  'GBP/JPY': 'GBPJPY=X',
  'XAU/USD': 'GC=F',
  'XAG/USD': 'SI=F',
  'XPT/USD': 'PL=F',
  'XPD/USD': 'PA=F',
  'WTI/USD': 'CL=F',
  'BRENT/USD': 'BZ=F',
  'NATGAS/USD': 'NG=F',
  'COPPER/USD': 'HG=F'
};

const DEFAULT_ASSETS = [
  { symbol: 'BTC/USDT', category: 'CRYPTO', binance: 'btcusdt', yahoo: 'BTC-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'ETH/USDT', category: 'CRYPTO', binance: 'ethusdt', yahoo: 'ETH-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'SOL/USDT', category: 'CRYPTO', binance: 'solusdt', yahoo: 'SOL-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'XRP/USDT', category: 'CRYPTO', binance: 'xrpusdt', yahoo: 'XRP-USD', dec: 4, price: 0, change24h: '' },
  { symbol: 'BNB/USDT', category: 'CRYPTO', binance: 'bnbusdt', yahoo: 'BNB-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'ADA/USDT', category: 'CRYPTO', binance: 'adausdt', yahoo: 'ADA-USD', dec: 4, price: 0, change24h: '' },
  { symbol: 'DOGE/USDT', category: 'CRYPTO', binance: 'dogeusdt', yahoo: 'DOGE-USD', dec: 5, price: 0, change24h: '' },
  { symbol: 'AVAX/USDT', category: 'CRYPTO', binance: 'avaxusdt', yahoo: 'AVAX-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'DOT/USDT', category: 'CRYPTO', binance: 'dotusdt', yahoo: 'DOT-USD', dec: 3, price: 0, change24h: '' },
  { symbol: 'LINK/USDT', category: 'CRYPTO', binance: 'linkusdt', yahoo: 'LINK-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'MATIC/USDT', category: 'CRYPTO', binance: 'polusdt', yahoo: 'POL-USD', dec: 4, price: 0, change24h: '' },
  { symbol: 'LTC/USDT', category: 'CRYPTO', binance: 'ltcusdt', yahoo: 'LTC-USD', dec: 2, price: 0, change24h: '' },
  { symbol: 'EUR/USD', category: 'FOREX', binance: '', yahoo: 'EURUSD=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'GBP/USD', category: 'FOREX', binance: '', yahoo: 'GBPUSD=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'USD/JPY', category: 'FOREX', binance: '', yahoo: 'JPY=X', dec: 3, price: 0, change24h: '' },
  { symbol: 'AUD/USD', category: 'FOREX', binance: '', yahoo: 'AUDUSD=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'USD/CAD', category: 'FOREX', binance: '', yahoo: 'CAD=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'USD/CHF', category: 'FOREX', binance: '', yahoo: 'CHF=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'NZD/USD', category: 'FOREX', binance: '', yahoo: 'NZDUSD=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'EUR/GBP', category: 'FOREX', binance: '', yahoo: 'EURGBP=X', dec: 5, price: 0, change24h: '' },
  { symbol: 'EUR/JPY', category: 'FOREX', binance: '', yahoo: 'EURJPY=X', dec: 3, price: 0, change24h: '' },
  { symbol: 'GBP/JPY', category: 'FOREX', binance: '', yahoo: 'GBPJPY=X', dec: 3, price: 0, change24h: '' },
  { symbol: 'XAU/USD', category: 'METALS', binance: '', yahoo: 'GC=F', dec: 2, price: 0, change24h: '' },
  { symbol: 'XAG/USD', category: 'METALS', binance: '', yahoo: 'SI=F', dec: 3, price: 0, change24h: '' },
  { symbol: 'XPT/USD', category: 'METALS', binance: '', yahoo: 'PL=F', dec: 2, price: 0, change24h: '' },
  { symbol: 'XPD/USD', category: 'METALS', binance: '', yahoo: 'PA=F', dec: 2, price: 0, change24h: '' },
  { symbol: 'WTI/USD', category: 'COMMODITIES', binance: '', yahoo: 'CL=F', dec: 2, price: 0, change24h: '' },
  { symbol: 'BRENT/USD', category: 'COMMODITIES', binance: '', yahoo: 'BZ=F', dec: 2, price: 0, change24h: '' },
  { symbol: 'NATGAS/USD', category: 'COMMODITIES', binance: '', yahoo: 'NG=F', dec: 3, price: 0, change24h: '' },
  { symbol: 'COPPER/USD', category: 'COMMODITIES', binance: '', yahoo: 'HG=F', dec: 4, price: 0, change24h: '' }
];

function createDefaultState() {
  return {
    adminEmail: process.env.ADMIN_USER ? String(process.env.ADMIN_USER).trim().toLowerCase() : '',
    adminPassword: process.env.ADMIN_PASS ? hashPassword(process.env.ADMIN_PASS) : '',
    notificationBar: 'TradeXZ market desk • Quotes update when provider data is available',
    clients: [],
    activeTrades: [],
    tradeHistory: [],
    deposits: [],
    withdrawals: [],
    wallets: [],
    indianBanks: [],
    assets: DEFAULT_ASSETS.map((a) => ({ ...a })),
    chat: [],
    tickets: [],
    suggestions: [],
    feedbacks: [],
    newsFeed: []
  };
}

const StateSchema = new mongoose.Schema({
  key: { type: String, unique: true, default: 'MAIN_STATE' },
  payload: { type: mongoose.Schema.Types.Mixed, required: true },
  revision: { type: Number, default: 0 }
});
const PlatformStateModel = mongoose.model('PlatformState', StateSchema);

let memoryState = createDefaultState();
let mongoReady = false;
let stateLoaded = false;
let envCredentialsApplied = false;
let stateRevision = 0;

function applyEnvCredentialsOnce(target) {
  if (envCredentialsApplied) return target;
  envCredentialsApplied = true;
  if (process.env.ADMIN_USER) {
    target.adminEmail = String(process.env.ADMIN_USER).trim().toLowerCase();
  }
  if (process.env.ADMIN_PASS) {
    target.adminPassword = hashPassword(process.env.ADMIN_PASS);
  }
  return target;
}

async function getState() {
  if (!mongoReady || stateLoaded) {
    return applyEnvCredentialsOnce(memoryState);
  }
  try {
    let doc = await PlatformStateModel.findOne({ key: 'MAIN_STATE' }).lean();
    if (stateLoaded) return memoryState;
    if (!doc) {
      try {
        await PlatformStateModel.create({ key: 'MAIN_STATE', payload: memoryState, revision: 0 });
        stateRevision = 0;
        stateLoaded = true;
        return memoryState;
      } catch (err) {
        if (err.code !== 11000) throw err;
        doc = await PlatformStateModel.findOne({ key: 'MAIN_STATE' }).lean();
        if (stateLoaded) return memoryState;
        if (!doc) throw err;
      }
    }
    stateRevision = Number(doc.revision || 0);
    const merged = { ...createDefaultState(), ...doc.payload };
    const existingAssets = Array.isArray(doc.payload?.assets) ? doc.payload.assets : [];
    if (existingAssets.length) {
      const defBySym = new Map(DEFAULT_ASSETS.map((d) => [d.symbol, d]));
      merged.assets = existingAssets.map((prev) => {
        const def = defBySym.get(prev.symbol);
        return def
          ? {
              ...def,
              ...prev,
              binance: prev.binance || def.binance || '',
              yahoo: prev.yahoo || def.yahoo || YAHOO_TICKER_MAP[prev.symbol] || '',
              price: Number(prev.price || 0),
              change24h: Number(prev.price || 0) > 0 ? prev.change24h || '' : ''
            }
          : prev;
      });
    } else {
      merged.assets = DEFAULT_ASSETS.map((a) => ({ ...a }));
    }

    let envSynced = false;
    if (process.env.ADMIN_USER && merged.adminEmail !== String(process.env.ADMIN_USER).trim().toLowerCase()) {
      merged.adminEmail = String(process.env.ADMIN_USER).trim().toLowerCase();
      envSynced = true;
    }
    if (process.env.ADMIN_PASS && !verifyPassword(merged.adminPassword, process.env.ADMIN_PASS)) {
      merged.adminPassword = hashPassword(process.env.ADMIN_PASS);
      envSynced = true;
    }
    envCredentialsApplied = true;
    memoryState = merged;
    stateLoaded = true;

    if (envSynced && mongoReady) {
      const filter = stateRevision === 0
        ? { key: 'MAIN_STATE', $or: [{ revision: 0 }, { revision: { $exists: false } }] }
        : { key: 'MAIN_STATE', revision: stateRevision };
      const saved = await PlatformStateModel.updateOne(filter, { $set: { payload: memoryState }, $inc: { revision: 1 } });
      if (!saved.matchedCount) throw new Error('Platform state changed during initialization');
      stateRevision += 1;
    }
    return memoryState;
  } catch (err) {
    console.error('Platform state load failed:', err.message);
    stateLoaded = false;
    throw err;
  }
}

function viewFor(st, session) {
  const base = {
    notificationBar: st.notificationBar,
    assets: st.assets,
    newsFeed: st.newsFeed,
    wallets: [],
    indianBanks: [],
    clients: [],
    activeTrades: [],
    tradeHistory: [],
    deposits: [],
    withdrawals: [],
    chat: [],
    tickets: [],
    suggestions: [],
    feedbacks: []
  };
  if (session && session.type === 'admin') {
    return {
      ...base,
      wallets: st.wallets,
      indianBanks: st.indianBanks,
      clients: st.clients.map(safeClient),
      activeTrades: st.activeTrades,
      tradeHistory: st.tradeHistory,
      deposits: st.deposits,
      withdrawals: st.withdrawals,
      chat: st.chat,
      tickets: st.tickets,
      suggestions: st.suggestions,
      feedbacks: st.feedbacks
    };
  }
  if (session && session.type === 'user') {
    const uid = session.id;
    const me = st.clients.find((c) => c.id === uid);
    return {
      ...base,
      wallets: st.wallets,
      indianBanks: st.indianBanks,
      clients: me ? [safeClient(me)] : [],
      activeTrades: st.activeTrades.filter((t) => t.userId === uid),
      tradeHistory: st.tradeHistory.filter((t) => t.userId === uid),
      deposits: st.deposits.filter((d) => d.userId === uid),
      withdrawals: st.withdrawals.filter((w) => w.userId === uid),
      chat: st.chat.filter((m) => m.userId === uid),
      tickets: st.tickets.filter((t) => t.userId === uid)
    };
  }
  return base;
}

function broadcastState(stateObj, dbErrMsg = '') {
  wss.clients.forEach((ws) => {
    if (ws.readyState === 1) {
      try {
        if (dbErrMsg) ws.send(JSON.stringify({ type: 'DB_ERROR', error: dbErrMsg }));
        ws.send(JSON.stringify({ type: 'STATE_UPDATE', state: viewFor(stateObj, getSession(ws.authToken)) }));
      } catch (err) {
        console.warn('WebSocket state broadcast failed:', err.message);
        ws.terminate();
      }
    }
  });
}

let saveChain = Promise.resolve();
let pendingSave = null;

async function persistAndBroadcastState(st) {
  if (mongoReady) {
    try {
      const filter = stateRevision === 0
        ? { key: 'MAIN_STATE', $or: [{ revision: 0 }, { revision: { $exists: false } }] }
        : { key: 'MAIN_STATE', revision: stateRevision };
      const saved = await PlatformStateModel.updateOne(filter, { $set: { payload: st }, $inc: { revision: 1 } });
      if (!saved.matchedCount) {
        const latest = await PlatformStateModel.findOne({ key: 'MAIN_STATE' }).lean();
        if (latest) {
          memoryState = { ...createDefaultState(), ...latest.payload };
          stateRevision = Number(latest.revision || 0);
          stateLoaded = true;
        }
        const conflict = new Error('Platform state changed in another worker. Please retry the request.');
        conflict.status = 409;
        throw conflict;
      }
      stateRevision += 1;
    } catch (err) {
      console.error('Platform state save failed:', err.message);
      if (err.status !== 409) stateLoaded = false;
      throw err;
    }
  }
  broadcastState(st);
}

function saveAndBroadcastState(st) {
  memoryState = st;
  if (pendingSave && pendingSave.st === st) return pendingSave.promise;
  const entry = { st, promise: null };
  entry.promise = saveChain.then(() => {
    if (pendingSave === entry) pendingSave = null;
    return persistAndBroadcastState(st);
  });
  pendingSave = entry;
  saveChain = entry.promise.catch(() => {});
  return entry.promise;
}

wss.on('connection', async (ws, req) => {
  try {
    const u = new URL(req.url || '/', 'http://localhost');
    ws.authToken = u.searchParams.get('token') || '';
  } catch (_e) {
    ws.authToken = '';
  }
  try {
    const st = await getState();
    ws.send(JSON.stringify({ type: 'STATE_UPDATE', state: viewFor(st, getSession(ws.authToken)) }));
  } catch (err) {
    console.error('WebSocket state initialization failed:', err.message);
    ws.close(1011, 'State unavailable');
  }
});

// ==================== OUTBOUND REQUEST THROTTLING ====================
function createHostLimiter({ name, maxConcurrent = 2, minGapMs = 100, maxQueue = 100, maxWaitMs = 15000 }) {
  let active = 0, lastStart = 0, cooldownUntil = 0, timer = null;
  const queue = [];

  function pump() {
    if (timer) return;
    while (queue.length && active < maxConcurrent) {
      const job = queue[0];
      if (Date.now() - job.enqueuedAt > maxWaitMs) {
        queue.shift();
        job.reject(new Error(`${name} queue wait exceeded`));
        continue;
      }
      const wait = lastStart + minGapMs - Date.now();
      if (wait > 0) {
        timer = setTimeout(() => { timer = null; pump(); }, wait);
        return;
      }
      queue.shift();
      active++;
      lastStart = Date.now();
      Promise.resolve()
        .then(job.task)
        .then(job.resolve, job.reject)
        .finally(() => { active--; pump(); });
    }
  }

  function schedule(task) {
    return new Promise((resolve, reject) => {
      if (Date.now() < cooldownUntil) return reject(new Error(`${name} cooling down`));
      if (queue.length >= maxQueue) return reject(new Error(`${name} queue full`));
      queue.push({ task, resolve, reject, enqueuedAt: Date.now() });
      pump();
    });
  }
  schedule.cooldown = (ms) => { cooldownUntil = Math.max(cooldownUntil, Date.now() + ms); };
  return schedule;
}

const yahooLimiter = createHostLimiter({ name: 'yahoo', maxConcurrent: 3, minGapMs: 120 });
const binanceLimiter = createHostLimiter({ name: 'binance', maxConcurrent: 2, minGapMs: 100 });
const frankfurterLimiter = createHostLimiter({ name: 'frankfurter', maxConcurrent: 1, minGapMs: 500, maxQueue: 5 });

function limitedFetch(limiter, url, init = {}, timeoutMs = 8000) {
  return limiter(async () => {
    const resp = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    if (resp.status === 429 || resp.status === 418) {
      const retryAfter = Number(resp.headers.get('retry-after'));
      limiter.cooldown(Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, 120) * 1000 : 30000);
    }
    return resp;
  });
}

const YAHOO_MIN_REFRESH_MS = Math.max(800, Number(process.env.YAHOO_MIN_REFRESH_MS) || 1000);
const yahooLastTry = new Map();
let lastPriceDbPersistAt = 0;
const PRICE_DB_PERSIST_MS = 15000;

// ==================== MARKET DATA ====================
function resolveYahooTicker(asset) {
  if (asset.yahoo && String(asset.yahoo).trim()) return String(asset.yahoo).trim();
  if (YAHOO_TICKER_MAP[asset.symbol]) return YAHOO_TICKER_MAP[asset.symbol];
  if (asset.category === 'CRYPTO') {
    const [base, quote] = String(asset.symbol || '').split('/');
    if (base) return `${base}-${quote === 'USDT' ? 'USD' : (quote || 'USD')}`;
  }
  return '';
}

const yahooInflight = new Map();
function fetchYahooChartData(ticker, interval = '1m', range = '1d') {
  const key = `${ticker}|${interval}|${range}`;
  if (yahooInflight.has(key)) return yahooInflight.get(key);
  const p = fetchYahooChartDataUncached(ticker, interval, range).finally(() => yahooInflight.delete(key));
  yahooInflight.set(key, p);
  return p;
}

async function fetchYahooChartDataUncached(ticker, interval = '1m', range = '1d') {
  const hosts = ['query2.finance.yahoo.com', 'query1.finance.yahoo.com'];
  let lastErr = null;
  for (const host of hosts) {
    const url = `https://${host}/v8/finance/chart/${encodeURIComponent(ticker)}?interval=${encodeURIComponent(interval)}&range=${encodeURIComponent(range)}&includePrePost=false&_=${Date.now()}`;
    try {
      const resp = await limitedFetch(yahooLimiter, url, {
        headers: { 'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json', 'Cache-Control': 'no-cache' }
      }, 6000);
      if (!resp.ok) throw new Error(`Yahoo HTTP ${resp.status}`);
      const json = await resp.json();
      const result = json?.chart?.result?.[0];
      if (!result) throw new Error('No Yahoo chart result');

      const meta = result.meta || {};
      const timestamps = result.timestamp || [];
      const q = result.indicators?.quote?.[0] || {};
      const candles = [];
      for (let i = 0; i < timestamps.length; i++) {
        const t = Number(timestamps[i]), o = Number(q.open?.[i]), h = Number(q.high?.[i]), l = Number(q.low?.[i]), c = Number(q.close?.[i]);
        if (Number.isFinite(t) && t > 0 && Number.isFinite(o) && Number.isFinite(h) && Number.isFinite(l) && Number.isFinite(c) && c > 0) {
          candles.push({ time: t, open: o, high: h, low: l, close: c });
        }
      }
      const lastCandleClose = candles.length ? candles[candles.length - 1].close : 0;
      const livePrice = Number(meta.regularMarketPrice || lastCandleClose || 0);
      const prevClose = Number(meta.chartPreviousClose || meta.previousClose || (candles.length > 1 ? candles[0].close : livePrice));
      const changePct = prevClose > 0 && livePrice > 0 ? ((livePrice - prevClose) / prevClose) * 100 : 0;
      return { livePrice, changePct, candles };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('Yahoo fetch failed');
}

const SPOT_METALS = { 'XAU/USD': 'XAU', 'XAG/USD': 'XAG', 'XPT/USD': 'XPT', 'XPD/USD': 'XPD' };
const SPOT_CACHE_TTL_MS = 5000;
const spotCache = new Map();

async function fetchSpotMetal(symbol) {
  const code = SPOT_METALS[symbol];
  if (!code) return 0;
  const hit = spotCache.get(symbol);
  if (hit && Date.now() - hit.at < SPOT_CACHE_TTL_MS) return hit.price;
  try {
    const resp = await limitedFetch(yahooLimiter, `https://api.gold-api.com/price/${code}`, { headers: { Accept: 'application/json' } }, 5000);
    if (!resp.ok) throw new Error(`gold-api HTTP ${resp.status}`);
    const json = await resp.json();
    const price = Number(json?.price);
    if (price > 0) {
      spotCache.set(symbol, { price, at: Date.now() });
      return price;
    }
  } catch (_e) {}
  return hit ? hit.price : 0;
}

const FX_CACHE_TTL_MS = 5 * 60 * 1000;
const FX_RETRY_BACKOFF_MS = 30 * 1000;
let fxCache = { rates: null, at: 0, nextTryAt: 0 };
let fxInflight = null;

function fetchFrankfurterFxMap() {
  const now = Date.now();
  if (fxCache.rates && now - fxCache.at < FX_CACHE_TTL_MS) return Promise.resolve(fxCache.rates);
  if (now < fxCache.nextTryAt) return Promise.resolve(fxCache.rates);
  if (fxInflight) return fxInflight;
  fxInflight = (async () => {
    try {
      const resp = await limitedFetch(frankfurterLimiter, 'https://api.frankfurter.dev/v1/latest?base=USD');
      if (!resp.ok) throw new Error(`Frankfurter HTTP ${resp.status}`);
      const data = await resp.json();
      if (data?.rates) {
        fxCache = { rates: data.rates, at: Date.now(), nextTryAt: 0 };
        return data.rates;
      }
      throw new Error('Frankfurter: no rates');
    } catch (_e) {
      fxCache.nextTryAt = Date.now() + FX_RETRY_BACKOFF_MS;
      return fxCache.rates;
    } finally {
      fxInflight = null;
    }
  })();
  return fxInflight;
}

let pricesBusy = false;
async function refreshGlobalPrices() {
  if (pricesBusy) return;
  pricesBusy = true;
  try {
    const st = await getState();
    if (!Array.isArray(st.assets)) st.assets = [];
    let updated = false;

    try {
      const resp = await limitedFetch(binanceLimiter, 'https://api.binance.com/api/v3/ticker/24hr', {}, 5000);
      if (resp.ok) {
        const tickers = await resp.json();
        const map = new Map(Array.isArray(tickers) ? tickers.map((t) => [t.symbol, t]) : []);
        st.assets.forEach((a) => {
          const key = String(a.binance || '').toUpperCase();
          if (key && map.has(key)) {
            const t = map.get(key);
            const p = Number(t.lastPrice);
            const pct = Number(t.priceChangePercent || 0);
            if (p > 0) {
              const nextPx = Number(p.toFixed(a.dec || 2));
              const nextPct = `${pct >= 0 ? '+' : ''}${pct.toFixed(2)}%`;
              if (a.price !== nextPx || a.change24h !== nextPct) {
                a.price = nextPx;
                a.change24h = nextPct;
                updated = true;
              }
            }
          }
        });
      }
    } catch (_e) {}

    const fxRates = await fetchFrankfurterFxMap();
    const pending = st.assets.filter((a) => !String(a.binance || '').trim());

    await Promise.all(pending.map(async (a) => {
      const yTicker = resolveYahooTicker(a);
      let gotLive = false;
      if (yTicker) {
        const nowTs = Date.now();
        if (nowTs - (yahooLastTry.get(a.symbol) || 0) < YAHOO_MIN_REFRESH_MS) return;
        yahooLastTry.set(a.symbol, nowTs);
        try {
          const spot = await fetchSpotMetal(a.symbol);
          const yData = await fetchYahooChartData(yTicker, '1m', '1d');
          if (spot > 0) {
            const nextPx = Number(spot.toFixed(a.dec || 2));
            const nextPct = `${yData.changePct >= 0 ? '+' : ''}${yData.changePct.toFixed(2)}%`;
            if (a.price !== nextPx || a.change24h !== nextPct) {
              a.price = nextPx; a.change24h = nextPct; updated = true;
            }
            gotLive = true;
            return;
          }
          if (yData.livePrice > 0) {
            const nextPx = Number(yData.livePrice.toFixed(a.dec || 2));
            const nextPct = `${yData.changePct >= 0 ? '+' : ''}${yData.changePct.toFixed(2)}%`;
            if (a.price !== nextPx || a.change24h !== nextPct) {
              a.price = nextPx; a.change24h = nextPct; updated = true;
            }
            gotLive = true;
          }
        } catch (_e) {}
      }

      if (!gotLive && a.category === 'FOREX' && fxRates) {
        const [base, quote] = String(a.symbol || '').split('/');
        let rate = 0;
        if (base === 'USD' && quote && fxRates[quote]) rate = Number(fxRates[quote]);
        else if (quote === 'USD' && base && fxRates[base]) rate = 1 / Number(fxRates[base]);
        else if (base && quote && fxRates[base] && fxRates[quote]) rate = Number(fxRates[quote]) / Number(fxRates[base]);
        if (rate > 0) {
          const nextPx = Number(rate.toFixed(a.dec || 5));
          if (a.price !== nextPx) { a.price = nextPx; updated = true; }
        }
      }
    }));

    if (updated) {
      memoryState = st;
      broadcastState(st);
      const now = Date.now();
      if (mongoReady && now - lastPriceDbPersistAt >= PRICE_DB_PERSIST_MS) {
        lastPriceDbPersistAt = now;
        await saveAndBroadcastState(st);
      }
    }
  } finally {
    pricesBusy = false;
  }
}

function getServerContractMultiplier(sym) {
  const s = String(sym || '').toUpperCase();
  if (s === 'XAU/USD') return 100;
  if (s === 'XAG/USD') return 5000;
  if (s === 'XPT/USD' || s === 'XPD/USD') return 100;
  return 1;
}

function computeTradePnl(trade, livePrice) {
  const entry = Number(trade.entryPrice || 0);
  const price = Number(livePrice || entry);
  const lot = Number(trade.lot || 0.01);
  const lev = Math.max(1, Number(trade.leverage || 100));
  const mult = getServerContractMultiplier(trade.symbol);
  const margin = Number(trade.margin || ((lot * (entry || price || 1) * mult) / lev) || 1);
  if (!(entry > 0) || !(price > 0)) return 0;
  const dir = trade.side === 'SELL' ? -1 : 1;
  const diff = (price - entry) * dir;
  const raw = diff * lot * mult;
  return Number(Math.max(-margin, Math.min(margin * 15, raw)).toFixed(2));
}

function settleTrade(client, trade, closePrice, reason) {
  const pnl = computeTradePnl(trade, closePrice);
  const marginReturned = Number(trade.margin || 0);
  if (client) {
    const beforeBalance = Number(client.balance || 0);
    client.balance = Math.max(0, Number((beforeBalance + marginReturned + pnl).toFixed(2)));
    if (!Array.isArray(client.balanceAudit)) client.balanceAudit = [];
    client.balanceAudit.unshift({
      type: 'TRADE_SETTLEMENT',
      referenceId: trade.id,
      amount: Number((client.balance - beforeBalance).toFixed(2)),
      before: beforeBalance,
      after: client.balance,
      time: istStamp()
    });
    client.balanceAudit = client.balanceAudit.slice(0, 50);
  }
  return {
    ...trade,
    closePrice,
    exitPrice: closePrice,
    marginReturned,
    contractMultiplier: getServerContractMultiplier(trade.symbol),
    netRealizedPnl: pnl,
    pnl,
    reason,
    closedAt: istStamp()
  };
}

let tradeLoopBusy = false;

setInterval(async () => {
  if (tradeLoopBusy) return;
  tradeLoopBusy = true;
  try {
    await withStateLock(async () => {
      const st = await getState();
      if (!st.activeTrades || !st.activeTrades.length) return;

      const now = Date.now();
      const stillActive = [];
      let changed = false;

      for (const t of st.activeTrades) {
        const asset = st.assets.find((a) => a.symbol === t.symbol);
        const live = asset && Number(asset.price) > 0 ? Number(asset.price) : 0;
        const tp = Number(t.tp || 0);
        const sl = Number(t.sl || 0);
        let closeReason = null;

        if (t.hasExpiry && t.expiryTs && now >= t.expiryTs) {
          closeReason = 'Expiry Settled';
        } else if (tp > 0 && ((t.side === 'BUY' && live >= tp) || (t.side === 'SELL' && live <= tp))) {
          closeReason = 'Take Profit Hit';
        } else if (sl > 0 && ((t.side === 'BUY' && live <= sl) || (t.side === 'SELL' && live >= sl))) {
          closeReason = 'Stop Loss Hit';
        }

        if (closeReason) {
          if (!(live > 0)) {
            stillActive.push(t);
            continue;
          }
          const client = st.clients.find((c) => c.id === t.userId);
          st.tradeHistory.unshift(settleTrade(client, t, live, closeReason));
          changed = true;
        } else {
          stillActive.push(t);
        }
      }

      if (changed) {
        st.activeTrades = stillActive;
        await saveAndBroadcastState(st);
      }
    });
  } catch (err) {
    console.error('Trade settlement loop failed:', err.message);
  } finally {
    tradeLoopBusy = false;
  }
}, 1000);

// ==================== API ROUTES ====================

app.get('/api/state', async (req, res) => {
  const st = await getState();
  res.json({ ok: true, state: viewFor(st, getSession(tokenFromReq(req))) });
});

app.get('/api/candles', async (req, res) => {
  const st = await getState();
  const symbol = String(req.query.symbol || 'BTC/USDT').toUpperCase();
  const interval = String(req.query.interval || '1m');
  const asset = (st.assets || []).find((a) => a.symbol === symbol);
  if (!asset) return res.status(404).json({ ok: false, error: 'Unknown instrument' });
  const dec = asset.dec || 2;
  const cacheKey = `${symbol}:${interval}`;

  const binanceTf = { '1m': '1m', '5m': '5m', '15m': '15m', '1H': '1h', '1D': '1d' };
  const totalBars = 350;

  if (asset.binance) {
    try {
      const url = `https://api.binance.com/api/v3/klines?symbol=${encodeURIComponent(asset.binance.toUpperCase())}&interval=${binanceTf[interval] || '1m'}&limit=${totalBars}`;
      const r = await limitedFetch(binanceLimiter, url);
      if (r.ok) {
        const rows = await r.json();
        if (Array.isArray(rows) && rows.length > 0) {
          const candles = rows.map((k) => ({
            time: Math.floor(Number(k[0]) / 1000),
            open: Number(Number(k[1]).toFixed(dec)),
            high: Number(Number(k[2]).toFixed(dec)),
            low: Number(Number(k[3]).toFixed(dec)),
            close: Number(Number(k[4]).toFixed(dec))
          }));
          const lastClose = candles[candles.length - 1].close;
          if (lastClose > 0) {
            asset.price = lastClose;
            memoryState = st;
            broadcastState(st);
          }
          cacheCandles(cacheKey, candles);
          return res.json({ ok: true, source: 'BINANCE HISTORICAL + LIVE', candles });
        }
      }
    } catch (_e) {}
  }

  const yTicker = resolveYahooTicker(asset);
  const tfConfig = {
    '1m': { yInterval: '1m', yRange: '1d', label: 'YAHOO 1M HISTORICAL' },
    '5m': { yInterval: '5m', yRange: '5d', label: 'YAHOO 5M HISTORICAL' },
    '15m': { yInterval: '15m', yRange: '5d', label: 'YAHOO 15M HISTORICAL' },
    '1H': { yInterval: '60m', yRange: '1mo', label: 'YAHOO 1H HISTORICAL' },
    '1D': { yInterval: '1d', yRange: '6mo', label: 'YAHOO 1D HISTORICAL' }
  }[interval] || { yInterval: '5m', yRange: '5d', label: 'YAHOO HISTORICAL' };

  if (yTicker) {
    try {
      const yData = await fetchYahooChartData(yTicker, tfConfig.yInterval, tfConfig.yRange);
      if (Array.isArray(yData.candles) && yData.candles.length > 0) {
        let offset = 0;
        const spot = await fetchSpotMetal(symbol);
        if (spot > 0 && yData.candles.length) {
          const lastClose = Number(yData.candles[yData.candles.length - 1].close);
          if (lastClose > 0) offset = spot - lastClose;
        }
        const formatted = yData.candles.slice(-totalBars).map((c) => ({
          time: c.time,
          open: Number((c.open + offset).toFixed(dec)),
          high: Number((c.high + offset).toFixed(dec)),
          low: Number((c.low + offset).toFixed(dec)),
          close: Number((c.close + offset).toFixed(dec))
        }));
        const spotNow = await fetchSpotMetal(symbol);
        if (spotNow > 0) {
          asset.price = Number(spotNow.toFixed(dec));
          memoryState = st;
          broadcastState(st);
        } else if (yData.livePrice > 0) {
          asset.price = Number(yData.livePrice.toFixed(dec));
          asset.change24h = `${yData.changePct >= 0 ? '+' : ''}${yData.changePct.toFixed(2)}%`;
          memoryState = st;
          broadcastState(st);
        }
        cacheCandles(cacheKey, formatted);
        return res.json({ ok: true, source: tfConfig.label, candles: formatted });
      }
    } catch (_e) {}
  }

  const cached = candleCache.get(cacheKey);
  if (cached && cached.length > 0) {
    return res.json({ ok: true, source: 'CACHED MARKET FEED', candles: cached });
  }

  return res.json({ ok: true, source: 'AWAITING LIVE FEED', candles: [] });
});

// ==================== EMAIL-ONLY OTP & AUTH ====================
app.post('/api/auth/send-otp', async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const purpose = str(req.body?.purpose || 'Verification', 60);
  if (!email || !email.includes('@') || email.length > 200) {
    return res.status(400).json({ ok: false, error: 'Valid email address required' });
  }

  const prev = otpStore.get(email);
  if (prev && Date.now() - (prev.sentAt || 0) < 30 * 1000) {
    return res.status(429).json({ ok: false, error: 'Please wait 30 seconds before requesting another OTP' });
  }

  const code = String(crypto.randomInt(100000, 1000000));
  otpStore.set(email, { code, sentAt: Date.now(), expiresAt: Date.now() + 10 * 60 * 1000, attempts: 0 });

  const senderEmail = String(process.env.MAIL_FROM || process.env.SMTP_FROM || process.env.SMTP_USER || '').trim();
  const textBody = `Your TRADEX email verification code for ${purpose} is ${code}. Valid for 10 minutes.`;

  if (process.env.BREVO_API_KEY) {
    if (!senderEmail) {
      otpStore.delete(email);
      return res.status(503).json({ ok: false, error: 'Sender email (MAIL_FROM, SMTP_FROM, or SMTP_USER) is not configured.' });
    }
    try {
      const apiResp = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'accept': 'application/json',
          'api-key': String(process.env.BREVO_API_KEY).trim(),
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          sender: { name: 'TRADEX', email: senderEmail },
          to: [{ email }],
          subject: `TRADEX — ${purpose} Code: ${code}`,
          textContent: textBody
        }),
        signal: AbortSignal.timeout(10000)
      });
      if (!apiResp.ok) {
        const errText = await apiResp.text();
        throw new Error(`Brevo API ${apiResp.status}: ${errText}`);
      }
      return res.json({ ok: true, channel: 'email' });
    } catch (err) {
      console.error('OTP mail failed:', err.message);
      otpStore.delete(email);
      return res.status(500).json({ ok: false, error: 'Could not send OTP email. Please try again.' });
    }
  }

  if (mailTransporter) {
    try {
      await mailTransporter.sendMail({
        from: senderEmail,
        to: email,
        subject: `TRADEX — ${purpose} Code: ${code}`,
        text: textBody
      });
      return res.json({ ok: true, channel: 'email' });
    } catch (err) {
      console.error('OTP mail failed:', err.message);
      otpStore.delete(email);
      return res.status(500).json({ ok: false, error: 'Could not send OTP email. Please try again.' });
    }
  }

  if (ALLOW_DEV_OTP) {
    return res.json({ ok: true, channel: 'email', devOtp: code });
  }
  console.error('OTP mail not configured: set BREVO_API_KEY or SMTP_HOST/SMTP_USER/SMTP_PASS.');
  otpStore.delete(email);
  return res.status(503).json({ ok: false, error: 'Email delivery is not configured. Please contact support.' });
});

app.post('/api/auth/register', async (req, res) => {
  const { name, email, phone, country, passwordHash, otp } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!name || !cleanEmail || !passwordHash) {
    return res.status(400).json({ ok: false, error: 'Name, email, and password are required' });
  }
  if (!cleanEmail.includes('@')) return res.status(400).json({ ok: false, error: 'Valid email required' });
  if (String(passwordHash).length < 6) return res.status(400).json({ ok: false, error: 'Password must be at least 6 characters' });
  if (!checkOtp(cleanEmail, otp)) {
    return res.status(401).json({ ok: false, error: 'Invalid or expired Email OTP' });
  }

  return withStateLock(async () => {
    const st = await getState();
    if (st.clients.some((c) => String(c.email || '').toLowerCase() === cleanEmail)) {
      return res.status(400).json({ ok: false, error: 'Email is already registered' });
    }
    const newClient = {
      id: makeId('USR'),
      uid: 'TX-' + crypto.randomInt(100000, 1000000),
      name: str(name, 100),
      email: cleanEmail,
      phone: str(phone, 30),
      country: str(country || 'India', 60),
      occupation: '',
      address: '',
      city: '',
      emergencyName: '',
      emergencyPhone: '',
      passwordHash: hashPassword(passwordHash),
      balance: 0,
      balanceAudit: [],
      kyc: 'UNVERIFIED',
      kycData: {},
      kycDocs: {},
      payoutMethods: [],
      notifications: [],
      avatar: '',
      frozen: false,
      createdAt: istStamp()
    };
    st.clients.unshift(newClient);
    otpStore.delete(cleanEmail);
    await saveAndBroadcastState(st);
    return res.json({ ok: true, client: safeClient(newClient), token: createSession('user', newClient.id) });
  });
});

app.post('/api/auth/login', async (req, res) => {
  if (tooManyAttempts(`login:${req.ip}`)) return res.status(429).json({ ok: false, error: 'Too many attempts. Try again later.' });
  const cleanEmail = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const st = await getState();
  const client = st.clients.find((c) => String(c.email || '').toLowerCase() === cleanEmail && verifyPassword(c.passwordHash, password));
  if (!client) return res.status(401).json({ ok: false, error: 'Invalid email or password' });
  if (client.frozen) return res.status(403).json({ ok: false, error: 'Account is frozen. Please contact Support.' });
  if (!String(client.passwordHash || '').startsWith('scrypt$')) {
    await withStateLock(async () => {
      const latest = await getState();
      const target = latest.clients.find((c) => c.id === client.id);
      if (target) {
        target.passwordHash = hashPassword(password);
        await saveAndBroadcastState(latest);
      }
    });
  }
  return res.json({ ok: true, client: safeClient(client), token: createSession('user', client.id) });
});

app.post('/api/admin/login', async (req, res) => {
  if (tooManyAttempts(`admin:${req.ip}`, 8)) return res.status(429).json({ ok: false, error: 'Too many attempts. Try again later.' });
  const validUser = String(process.env.ADMIN_USER || '').trim().toLowerCase();
  const validPass = String(process.env.ADMIN_PASS || '');
  if (!validUser || !validPass) {
    return res.status(503).json({ ok: false, error: 'Admin sign-in is unavailable. Configure ADMIN_USER and ADMIN_PASS in .env.' });
  }
  const email = String(req.body?.email || '').trim().toLowerCase();
  const otp = String(req.body?.otp || '').trim();
  const password = String(req.body?.password || '');
  const expectedPassBytes = Buffer.from(validPass);
  const providedPassBytes = Buffer.from(password);
  const passwordMatches = expectedPassBytes.length === providedPassBytes.length && crypto.timingSafeEqual(expectedPassBytes, providedPassBytes);
  if (email !== validUser || !passwordMatches) {
    return res.status(401).json({ ok: false, error: 'Invalid Admin email or password' });
  }
  if (!checkOtp(email, otp)) {
    return res.status(401).json({ ok: false, error: 'Invalid or expired Admin Email OTP' });
  }

  otpStore.delete(email);
  return res.json({ ok: true, token: createSession('admin', 'ADMIN') });
});

// ==================== LIVE TRADING ROUTES ====================
app.post('/api/trades/open', requireUser, async (req, res) => {
  const { requestId, symbol, side, lot, leverage, tp, sl, timerSeconds } = req.body || {};
  const requestKey = str(requestId, 100);
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (client.frozen) return res.status(403).json({ ok: false, error: 'Account frozen' });

    if (requestKey) {
      const requestFingerprint = crypto.createHash('sha256').update(JSON.stringify({ symbol, side, lot, leverage, tp, sl, timerSeconds })).digest('hex');
      const existing = [...st.activeTrades, ...st.tradeHistory].find((trade) => trade.userId === client.id && trade.requestId === requestKey);
      if (existing) {
        if (existing.requestFingerprint !== requestFingerprint) return res.status(409).json({ ok: false, error: 'Request ID was already used for a different order' });
        return res.json({ ok: true, trade: existing, duplicate: true, state: viewFor(st, req.session) });
      }
    }

    const safeSymbol = str(symbol, 30);
    const safeSide = String(side || '').toUpperCase();
    if (!['BUY', 'SELL'].includes(safeSide)) return res.status(400).json({ ok: false, error: 'Invalid trade side' });
    const asset = st.assets.find((a) => a.symbol === safeSymbol);
    if (!asset) return res.status(400).json({ ok: false, error: 'Unknown instrument' });
    const entryPrice = Number(asset.price || 0);
    if (!(entryPrice > 0)) return res.status(400).json({ ok: false, error: 'Live market price unavailable' });

    const lotNum = Number(lot);
    if (!Number.isFinite(lotNum) || lotNum < 0.01 || lotNum > 100000) return res.status(400).json({ ok: false, error: 'Invalid lot size' });
    const cleanLot = Math.max(0.01, Number(lotNum.toFixed(2)));
    const levNum = leverage === undefined || leverage === null || leverage === '' ? 100 : Number(leverage);
    if (!Number.isFinite(levNum) || levNum < 1 || levNum > 500) return res.status(400).json({ ok: false, error: 'Invalid leverage' });
    const cleanLev = Math.round(levNum);
    const mult = getServerContractMultiplier(safeSymbol);
    const margin = Number(((cleanLot * entryPrice * mult) / cleanLev).toFixed(2));
    if (!Number.isFinite(margin) || margin <= 0) return res.status(400).json({ ok: false, error: 'Invalid margin requirement' });

    if (Number(client.balance || 0) < margin) {
      return res.status(400).json({ ok: false, error: `Insufficient balance. Required margin: $${margin.toFixed(2)}` });
    }

    const tpNum = tp !== undefined && tp !== null && String(tp).trim() !== '' ? Number(tp) : null;
    const slNum = sl !== undefined && sl !== null && String(sl).trim() !== '' ? Number(sl) : null;
    if ((tpNum !== null && (!Number.isFinite(tpNum) || !(tpNum > 0))) || (slNum !== null && (!Number.isFinite(slNum) || !(slNum > 0)))) {
      return res.status(400).json({ ok: false, error: 'Invalid Take Profit / Stop Loss' });
    }
    const expiryNum = timerSeconds === undefined || timerSeconds === null || timerSeconds === '' ? 0 : Number(timerSeconds);
    if (!Number.isFinite(expiryNum) || expiryNum < 0 || expiryNum > 86400) return res.status(400).json({ ok: false, error: 'Invalid expiry duration' });

    const beforeBalance = Number(client.balance || 0);
    client.balance = Number((Number(client.balance) - margin).toFixed(2));
    if (!Array.isArray(client.balanceAudit)) client.balanceAudit = [];
    client.balanceAudit.unshift({ type: 'TRADE_MARGIN_LOCK', referenceId: requestKey || '', amount: -margin, before: beforeBalance, after: client.balance, time: istStamp() });
    client.balanceAudit = client.balanceAudit.slice(0, 50);
    const requestFingerprint = requestKey ? crypto.createHash('sha256').update(JSON.stringify({ symbol, side, lot, leverage, tp, sl, timerSeconds })).digest('hex') : '';
    const sec = Math.floor(expiryNum);
    const trade = {
      id: makeId('TRD'),
      requestId: requestKey || '',
      requestFingerprint,
      userId: client.id,
      userName: client.name,
      symbol: safeSymbol,
      side: safeSide,
      lot: cleanLot,
      leverage: cleanLev,
      entryPrice,
      margin,
      tp: tpNum,
      sl: slNum,
      hasExpiry: sec > 0,
      expiryTs: sec > 0 ? Date.now() + sec * 1000 : null,
      openedAt: istStamp()
    };

    st.activeTrades.unshift(trade);
    await saveAndBroadcastState(st);
    return res.json({ ok: true, trade, state: viewFor(st, req.session) });
  });
});

app.post('/api/trades/close', requireUser, async (req, res) => {
  const { tradeId, reason } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const idx = st.activeTrades.findIndex((t) => t.id === tradeId);
    if (idx === -1) return res.status(404).json({ ok: false, error: 'Active trade not found' });

    const trade = st.activeTrades[idx];
    if (trade.userId !== req.session.id) return res.status(403).json({ ok: false, error: 'Not your position' });

    const asset = st.assets.find((a) => a.symbol === trade.symbol);
    const finalClosePrice = asset && Number(asset.price) > 0 ? Number(asset.price) : 0;
    if (!(finalClosePrice > 0)) {
      return res.status(409).json({ ok: false, error: 'Live mark price is unavailable. Position was not closed.' });
    }
    const client = st.clients.find((c) => c.id === trade.userId);
    const settlement = settleTrade(client, trade, finalClosePrice, str(reason, 40) || 'Manual Close');

    st.activeTrades.splice(idx, 1);
    st.tradeHistory.unshift(settlement);
    await saveAndBroadcastState(st);
    return res.json({ ok: true, pnl: settlement.pnl, closePrice: finalClosePrice, state: viewFor(st, req.session) });
  });
});

// ==================== KYC, PROFILE, FINANCE & SUPPORT ====================
app.post(
  '/api/kyc/submit',
  requireUser,
  upload.fields([{ name: 'front', maxCount: 1 }, { name: 'back', maxCount: 1 }, { name: 'selfie', maxCount: 1 }]),
  validateUploadedFiles,
  async (req, res) => {
    const { idType, idNumber, address } = req.body || {};
    const files = req.files || {};
    return withStateLock(async () => {
      const st = await getState();
      const client = st.clients.find((c) => c.id === req.session.id);
      if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
      if (client.kyc === 'VERIFIED') return res.status(400).json({ ok: false, error: 'KYC is already verified' });
      if (!files.front?.[0] || !files.back?.[0] || !files.selfie?.[0]) {
        return res.status(400).json({ ok: false, error: 'Front, back, and selfie images are required' });
      }
      if (!str(idNumber, 60)) return res.status(400).json({ ok: false, error: 'ID number is required' });

      client.kyc = 'PENDING';
      client.kycData = {
        realName: client.name,
        idType: str(idType, 60) || 'National ID / Aadhaar',
        idNumber: str(idNumber, 60),
        address: str(address, 300) || client.address || ''
      };
      client.kycDocs = {
        front: `/uploads/${files.front[0].filename}`,
        back: `/uploads/${files.back[0].filename}`,
        selfie: `/uploads/${files.selfie[0].filename}`
      };
      await saveAndBroadcastState(st);
      return userOk(res, st, req.session);
    });
  }
);

app.post('/api/profile/update', requireUser, async (req, res) => {
  const { name, phone, occupation, address, city, country, emergencyName, emergencyPhone } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (name) client.name = str(name, 100);
    if (phone) client.phone = str(phone, 30);
    if (occupation !== undefined) client.occupation = str(occupation, 100);
    if (address !== undefined) client.address = str(address, 300);
    if (city !== undefined) client.city = str(city, 100);
    if (country !== undefined) client.country = str(country, 60);
    if (emergencyName !== undefined) client.emergencyName = str(emergencyName, 100);
    if (emergencyPhone !== undefined) client.emergencyPhone = str(emergencyPhone, 30);
    await saveAndBroadcastState(st);
    return res.json({ ok: true, client: safeClient(client), state: viewFor(st, req.session) });
  });
});

app.post('/api/profile/password', requireUser, async (req, res) => {
  const { newPassword } = req.body || {};
  if (!newPassword || String(newPassword).length < 6) {
    return res.status(400).json({ ok: false, error: 'Password must be at least 6 characters' });
  }
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    client.passwordHash = hashPassword(newPassword);
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/profile/payout-method', requireUser, upload.single('ownershipProof'), validateUploadedFiles, async (req, res) => {
  const { type, label, holderName, value, ifscOrNetwork } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (!str(label, 80) || !str(value, 200)) return res.status(400).json({ ok: false, error: 'Label and account / wallet are required' });
    if (type !== 'CRYPTO' && !req.file) return res.status(400).json({ ok: false, error: 'Bank ownership proof is required' });
    if (!Array.isArray(client.payoutMethods)) client.payoutMethods = [];
    if (client.payoutMethods.length >= 20) return res.status(400).json({ ok: false, error: 'Maximum payout accounts reached' });
    client.payoutMethods.push({
      id: makeId('PM'),
      type: type === 'CRYPTO' ? 'CRYPTO' : 'BANK',
      label: str(label, 80),
      holderName: str(holderName, 100) || client.name,
      value: str(value, 200),
      ifscOrNetwork: str(ifscOrNetwork, 60),
      ownershipProofUrl: req.file ? `/uploads/${req.file.filename}` : '',
      ownershipProofName: req.file ? str(req.file.originalname, 180) : '',
      status: 'PENDING',
      addedAt: istStamp()
    });
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/profile/avatar', requireUser, upload.single('avatar'), validateUploadedFiles, async (req, res) => {
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client || !req.file) return res.status(400).json({ ok: false, error: 'Missing file or user' });
    client.avatar = `/uploads/${req.file.filename}`;
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/deposits/create', requireUser, upload.single('slip'), validateUploadedFiles, async (req, res) => {
  const { amount, method, reference } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    const amt = Number(amount);
    if (!Number.isFinite(amt) || amt <= 0) return res.status(400).json({ ok: false, error: 'Enter a valid deposit amount' });
    if (!str(reference, 200)) return res.status(400).json({ ok: false, error: 'Transaction reference is required' });
    if (!req.file) return res.status(400).json({ ok: false, error: 'Payment slip is required' });
    st.deposits.unshift({
      id: makeId('DEP'),
      userId: client.id,
      userName: client.name,
      userUid: client.uid,
      amount: Number(amt.toFixed(2)),
      method: str(method, 120),
      reference: str(reference, 200),
      slipUrl: `/uploads/${req.file.filename}`,
      status: 'PENDING',
      createdAt: istStamp()
    });
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/withdrawals/create', requireUser, async (req, res) => {
  const { amount, channel, destination, otp } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (client.frozen) return res.status(403).json({ ok: false, error: 'Account frozen' });
    if (client.kyc !== 'VERIFIED') return res.status(403).json({ ok: false, error: 'KYC verification required before withdrawal' });

    const amt = Number(amount);
    if (!Number.isFinite(amt) || amt <= 0) return res.status(400).json({ ok: false, error: 'Enter a valid withdrawal amount' });
    const cleanAmt = Number(amt.toFixed(2));
    const dest = str(destination, 400);
    if (!dest) return res.status(400).json({ ok: false, error: 'Destination is required' });

    const approved = (client.payoutMethods || []).filter((p) => p.status === 'APPROVED');
    if (!approved.some((p) => p.value && dest.includes(p.value))) {
      return res.status(400).json({ ok: false, error: 'Destination must be one of your verified payout accounts' });
    }
    if (!checkOtp(client.email.toLowerCase(), otp)) return res.status(401).json({ ok: false, error: 'Invalid or expired Email OTP' });
    if (Number(client.balance) < cleanAmt) return res.status(400).json({ ok: false, error: 'Insufficient balance' });

    otpStore.delete(client.email.toLowerCase());
    const beforeBalance = Number(client.balance || 0);
    client.balance = Number((Number(client.balance) - cleanAmt).toFixed(2));
    const withdrawalId = makeId('WDR');
    if (!Array.isArray(client.balanceAudit)) client.balanceAudit = [];
    client.balanceAudit.unshift({ type: 'WITHDRAWAL_REQUEST', referenceId: withdrawalId, amount: -cleanAmt, before: beforeBalance, after: client.balance, time: istStamp() });
    client.balanceAudit = client.balanceAudit.slice(0, 50);
    st.withdrawals.unshift({
      id: withdrawalId,
      userId: client.id,
      userName: client.name,
      userUid: client.uid,
      amount: cleanAmt,
      channel: str(channel, 80),
      destination: dest,
      accountHolder: client.name,
      status: 'PENDING',
      createdAt: istStamp()
    });
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/support/chat', requireAnySession, upload.single('attachment'), validateUploadedFiles, async (req, res) => {
  const { userId, text } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    let targetId, sender, displayName;
    if (req.session.type === 'admin') {
      targetId = String(userId || '');
      const target = st.clients.find((c) => c.id === targetId);
      if (!target) return res.status(404).json({ ok: false, error: 'Client not found' });
      sender = 'agent';
      displayName = 'Support Agent';
    } else {
      const me = st.clients.find((c) => c.id === req.session.id);
      if (!me) return res.status(404).json({ ok: false, error: 'Client not found' });
      targetId = me.id;
      sender = 'user';
      displayName = `${me.name} (${me.uid})`;
    }
    st.chat.push({
      id: makeId('MSG'),
      userId: targetId,
      userName: displayName,
      sender,
      text: str(text, 2000) || '(Attachment)',
      attachmentUrl: req.file ? `/uploads/${req.file.filename}` : null,
      time: istStamp()
    });
    if (st.chat.length > 3000) st.chat.splice(0, st.chat.length - 3000);
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/support/ticket', requireUser, async (req, res) => {
  const { category, subject, description } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (!str(subject, 200) || !str(description, 4000)) return res.status(400).json({ ok: false, error: 'Subject and description required' });
    st.tickets.unshift({
      id: makeId('TKT'),
      userId: client.id,
      userName: client.name,
      userUid: client.uid || '',
      userEmail: client.email || '',
      category: str(category, 80),
      subject: str(subject, 200),
      description: str(description, 4000),
      adminReply: '',
      status: 'OPEN',
      createdAt: istStamp()
    });
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/support/suggestion', requireUser, async (req, res) => {
  const { title, body } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (!str(title, 200) || !str(body, 4000)) return res.status(400).json({ ok: false, error: 'Title and description required' });
    st.suggestions.unshift({ id: makeId('SUG'), userId: client.id, userName: client.name, title: str(title, 200), body: str(body, 4000), createdAt: istStamp() });
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

app.post('/api/support/feedback', requireUser, async (req, res) => {
  const { rating, body } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === req.session.id);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (!str(body, 4000)) return res.status(400).json({ ok: false, error: 'Feedback text required' });
    const r = Math.min(5, Math.max(1, Number(rating) || 5));
    st.feedbacks.unshift({ id: makeId('FDB'), userId: client.id, userName: client.name, rating: r, body: str(body, 4000), createdAt: istStamp() });
    await saveAndBroadcastState(st);
    return userOk(res, st, req.session);
  });
});

// ==================== ADMIN ROUTES ====================
const ADMIN_HTML_PATH = path.join(__dirname, 'admin.html');
app.get('/admin', (_req, res) => {
  res.sendFile(ADMIN_HTML_PATH, (err) => {
    if (err && !res.headersSent) res.status(err.code === 'ENOENT' ? 404 : 500).type('text/plain').send('Admin console unavailable: admin.html not found on the server.');
  });
});

app.use('/api/admin', (req, res, next) => (req.path === '/login' ? next() : requireAdmin(req, res, next)));
app.get('/api/admin/session', requireAdmin, (_req, res) => res.json({ ok: true }));

app.post('/api/admin/client-action', requireAdmin, async (req, res) => {
  const { action, clientId, amount, kycStatus, payoutMethodId, pmStatus, noteTitle, noteBody } = req.body || {};
  if (!['ADJUST_BALANCE', 'TOGGLE_FREEZE', 'SET_KYC', 'VERIFY_PAYOUT', 'SEND_NOTIFICATION'].includes(action)) {
    return res.status(400).json({ ok: false, error: 'Invalid client action' });
  }
  return withStateLock(async () => {
    const st = await getState();
    const client = st.clients.find((c) => c.id === clientId);
    if (!client) return res.status(404).json({ ok: false, error: 'Client not found' });
    if (action === 'ADJUST_BALANCE') {
      const amt = Number(amount);
      if (!Number.isFinite(amt)) return res.status(400).json({ ok: false, error: 'Invalid amount' });
      const beforeBalance = Number(client.balance || 0);
      client.balance = Math.max(0, Number((beforeBalance + amt).toFixed(2)));
      if (!Array.isArray(client.balanceAudit)) client.balanceAudit = [];
      client.balanceAudit.unshift({ type: 'ADMIN_BALANCE_ADJUSTMENT', amount: Number((client.balance - beforeBalance).toFixed(2)), before: beforeBalance, after: Number(client.balance || 0), time: istStamp() });
      client.balanceAudit = client.balanceAudit.slice(0, 50);
    }
    if (action === 'TOGGLE_FREEZE') client.frozen = !client.frozen;
    if (action === 'SET_KYC') {
      if (!['UNVERIFIED', 'PENDING', 'VERIFIED', 'REJECTED'].includes(kycStatus)) return res.status(400).json({ ok: false, error: 'Invalid KYC status' });
      client.kyc = kycStatus;
    }
    if (action === 'VERIFY_PAYOUT') {
      const pm = (client.payoutMethods || []).find((p) => p.id === payoutMethodId);
      if (!pm) return res.status(404).json({ ok: false, error: 'Payout method not found' });
      if (!['APPROVED', 'REJECTED', 'PENDING'].includes(pmStatus)) return res.status(400).json({ ok: false, error: 'Invalid payout status' });
      pm.status = pmStatus;
    }
    if (action === 'SEND_NOTIFICATION') {
      if (!Array.isArray(client.notifications)) client.notifications = [];
      client.notifications.unshift({ id: makeId('NTF'), title: str(noteTitle, 200) || 'Admin Notice', body: str(noteBody, 2000), time: istStamp() });
    }
    await saveAndBroadcastState(st);
    return adminOk(res, st);
  });
});

app.post('/api/admin/finance-action', requireAdmin, async (req, res) => {
  const { type, id, status } = req.body || {};
  if (!['DEPOSIT', 'WITHDRAWAL'].includes(type) || !str(id, 100)) return res.status(400).json({ ok: false, error: 'Invalid finance record' });
  if (!['APPROVED', 'REJECTED'].includes(status)) return res.status(400).json({ ok: false, error: 'Invalid status' });
  return withStateLock(async () => {
    const st = await getState();
    if (type === 'DEPOSIT') {
      const d = st.deposits.find((x) => x.id === id);
      if (!d) return res.status(404).json({ ok: false, error: 'Deposit request not found' });
      if (d.status !== 'PENDING') {
        if (d.status !== status) return res.status(409).json({ ok: false, error: 'Deposit request was already processed' });
      } else {
        const c = st.clients.find((u) => u.id === d.userId);
        if (status === 'APPROVED' && !c) return res.status(409).json({ ok: false, error: 'Deposit owner no longer exists' });
        d.status = status;
        if (status === 'APPROVED') {
          const amount = Number(d.amount);
          const beforeBalance = Number(c.balance || 0);
          c.balance = Number((beforeBalance + amount).toFixed(2));
          if (!Array.isArray(c.balanceAudit)) c.balanceAudit = [];
          c.balanceAudit.unshift({ type: 'DEPOSIT_APPROVAL', referenceId: d.id, amount, before: beforeBalance, after: c.balance, time: istStamp() });
          c.balanceAudit = c.balanceAudit.slice(0, 50);
        }
      }
    } else if (type === 'WITHDRAWAL') {
      const w = st.withdrawals.find((x) => x.id === id);
      if (!w) return res.status(404).json({ ok: false, error: 'Withdrawal request not found' });
      if (w.status !== 'PENDING') {
        if (w.status !== status) return res.status(409).json({ ok: false, error: 'Withdrawal request was already processed' });
      } else {
        const c = st.clients.find((u) => u.id === w.userId);
        if (status === 'REJECTED' && !c) return res.status(409).json({ ok: false, error: 'Withdrawal owner no longer exists' });
        w.status = status;
        if (status === 'REJECTED') {
          const amount = Number(w.amount);
          const beforeBalance = Number(c.balance || 0);
          c.balance = Number((beforeBalance + amount).toFixed(2));
          if (!Array.isArray(c.balanceAudit)) c.balanceAudit = [];
          c.balanceAudit.unshift({ type: 'WITHDRAWAL_REJECTION', referenceId: w.id, amount, before: beforeBalance, after: c.balance, time: istStamp() });
          c.balanceAudit = c.balanceAudit.slice(0, 50);
        }
      }
    }
    await saveAndBroadcastState(st);
    return adminOk(res, st);
  });
});

app.post('/api/admin/wallets', requireAdmin, async (req, res) => {
  const { action, id, asset, network, address } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    if (action === 'ADD') st.wallets.push({ id: makeId('WLT'), asset: str(asset, 60), network: str(network, 60), address: str(address, 200) });
    if (action === 'REMOVE') st.wallets = st.wallets.filter((x) => x.id !== id);
    if (action === 'UPDATE') {
      const w = st.wallets.find((x) => x.id === id);
      if (w) w.address = str(address, 200);
    }
    await saveAndBroadcastState(st);
    return adminOk(res, st);
  });
});

app.post('/api/admin/banks', requireAdmin, async (req, res) => {
  const { action, id, bankName, accountName, accountNumber, ifsc, upi } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    if (action === 'ADD') st.indianBanks.push({ id: makeId('BNK'), bankName: str(bankName, 100), accountName: str(accountName, 100), accountNumber: str(accountNumber, 60), ifsc: str(ifsc, 30), upi: str(upi, 100) });
    if (action === 'REMOVE') st.indianBanks = st.indianBanks.filter((x) => x.id !== id);
    if (action === 'UPDATE') {
      const b = st.indianBanks.find((x) => x.id === id);
      if (b) { b.accountNumber = str(accountNumber, 60); b.ifsc = str(ifsc, 30); b.upi = str(upi, 100); }
    }
    await saveAndBroadcastState(st);
    return adminOk(res, st);
  });
});

app.post('/api/admin/assets', requireAdmin, async (req, res) => {
  const { action, symbol, category, binance, yahoo, dec } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    if (action === 'ADD') {
      const sym = String(symbol || '').trim().toUpperCase();
      if (sym && !st.assets.some((a) => a.symbol === sym)) {
        st.assets.push({
          symbol: sym,
          category: ['CRYPTO', 'FOREX', 'METALS', 'COMMODITIES'].includes(category) ? category : 'CRYPTO',
          binance: String(binance || '').trim().toLowerCase(),
          yahoo: String(yahoo || YAHOO_TICKER_MAP[sym] || '').trim(),
          dec: Math.min(8, Math.max(0, Number(dec) || 2)),
          price: 0,
          change24h: ''
        });
      }
    }
    if (action === 'REMOVE') st.assets = st.assets.filter((x) => x.symbol !== symbol);
    await saveAndBroadcastState(st);
    refreshGlobalPrices();
    return adminOk(res, st);
  });
});

app.post('/api/admin/news', requireAdmin, async (req, res) => {
  const { action, id, type, title, body, tag, notificationBar, ticketId, adminReply } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    if (action === 'BANNER') st.notificationBar = str(notificationBar, 300);
    if (action === 'ADD_NEWS') {
      const cleanTitle = str(title, 200), cleanBody = str(body, 1000);
      if (!cleanTitle || !cleanBody) return res.status(400).json({ ok: false, error: 'Title and body are required' });
      st.newsFeed.unshift({ id: makeId('NWS'), type: ['NEWS', 'FEED', 'STORY'].includes(type) ? type : 'NEWS', tag: str(tag, 30) || 'UPDATE', title: cleanTitle, body: cleanBody, time: istStamp() });
    }
    if (action === 'UPDATE_NEWS') {
      const item = (st.newsFeed || []).find((entry) => entry.id === id);
      if (!item) return res.status(404).json({ ok: false, error: 'News item not found' });
      const cleanTitle = str(title, 200), cleanBody = str(body, 1000);
      if (!cleanTitle || !cleanBody) return res.status(400).json({ ok: false, error: 'Title and body are required' });
      item.type = ['NEWS', 'FEED', 'STORY'].includes(type) ? type : item.type || 'NEWS';
      item.tag = str(tag, 30) || 'UPDATE';
      item.title = cleanTitle;
      item.body = cleanBody;
      item.time = istStamp();
    }
    if (action === 'DELETE_NEWS') {
      const items = st.newsFeed || [];
      if (!items.some((entry) => entry.id === id)) return res.status(404).json({ ok: false, error: 'News item not found' });
      st.newsFeed = items.filter((entry) => entry.id !== id);
    }
    if (action === 'RESOLVE_TICKET') {
      const t = st.tickets.find((x) => x.id === ticketId);
      if (t) { t.status = 'RESOLVED'; if (adminReply) t.adminReply = str(adminReply, 2000); }
    }
    await saveAndBroadcastState(st);
    return adminOk(res, st);
  });
});

app.post('/api/admin/password', requireAdmin, async (req, res) => {
  const { currentPass, newPass } = req.body || {};
  return withStateLock(async () => {
    const st = await getState();
    const validPass = st.adminPassword || '';
    if (!validPass || !verifyPassword(validPass, currentPass)) return res.status(401).json({ ok: false, error: 'Invalid current password' });
    if (!newPass || String(newPass).length < 6) return res.status(400).json({ ok: false, error: 'New password must be at least 6 characters' });
    st.adminPassword = hashPassword(newPass);
    await saveAndBroadcastState(st);
    return res.json({ ok: true, message: 'Admin password updated successfully' });
  });
});

app.use((err, _req, res, _next) => {
  console.error('Request error:', err && err.message);
  const status = Number(err && (err.status || err.statusCode)) || (err instanceof multer.MulterError ? 400 : 500);
  res.status(status).json({ ok: false, error: (err && err.message) || 'Request failed' });
});

mongoose
  .connect(MONGODB_URI, { serverSelectionTimeoutMS: 15000 })
  .then(() => {
    mongoReady = true;
    console.log('MongoDB Connected');
    refreshGlobalPrices();
    server.listen(PORT, () => console.log(`TRADEX Server running on port ${PORT}`));
  })
  .catch((err) => {
    mongoReady = false;
    console.error(`MongoDB connection failed (${err.name || 'Error'}); server startup aborted.`);
    process.exit(1);
  });

setInterval(() => { refreshGlobalPrices(); }, 2000);

for (const f of ['admin.html', 'index.html']) {
  if (!fs.existsSync(path.join(__dirname, f))) console.warn(`${f} not found next to server.js`);
}
if (Number(process.env.WEB_CONCURRENCY) > 1) {
  console.warn('WEB_CONCURRENCY > 1: sessions, OTPs and rate limits are process-local; without MongoDB, platform state is also process-local. Mongo-backed concurrent writes may return 409 for retry.');
}
const missingAdminCredentials = ['ADMIN_USER', 'ADMIN_PASS'].filter((key) => !process.env[key]);
if (missingAdminCredentials.length) console.warn(`${missingAdminCredentials.join(' and ')} ${missingAdminCredentials.length === 1 ? 'is' : 'are'} not set; admin login is disabled until configured in .env.`);
