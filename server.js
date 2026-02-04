/*
  Express backend with Firebase Admin integration.
  - POST /api/complete-task {taskType, captchaToken}
  - POST /api/withdraw {points}
  - GET  /api/profile
*/

const path = require('path');
const express = require('express');
require('dotenv').config();
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const axios = require('axios');
const adminModule = require('./firebaseAdmin');

const app = express();
app.disable('x-powered-by');

const isProd = process.env.NODE_ENV === 'production';
const BODY_LIMIT = process.env.BODY_LIMIT || '100kb';
const ENABLE_HSTS = process.env.ENABLE_HSTS === '1';

const cspDirectives = {
  "default-src": ["'self'"],
  "script-src": ["'self'", "https://www.gstatic.com", "https://www.google.com", "https://www.recaptcha.net"],
  "style-src": ["'self'", "https://fonts.googleapis.com"],
  "font-src": ["'self'", "https://fonts.gstatic.com"],
  "img-src": ["'self'", "data:"],
  "frame-src": ["https://www.google.com", "https://www.recaptcha.net"],
  "connect-src": [
    "'self'",
    "https://www.google.com",
    "https://www.recaptcha.net",
    "https://www.gstatic.com",
    "https://identitytoolkit.googleapis.com",
    "https://securetoken.googleapis.com",
    "https://www.googleapis.com"
  ],
  "object-src": ["'none'"],
  "base-uri": ["'self'"],
  "form-action": ["'self'"]
};

app.use(helmet({
  hsts: ENABLE_HSTS ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  contentSecurityPolicy: {
    useDefaults: true,
    directives: cspDirectives
  },
  crossOriginEmbedderPolicy: false
}));

// Trust proxy when deployed behind a proxy (set TRUST_PROXY=1 in production)
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);

// Redirect HTTP to HTTPS in production (when behind proxy)
if (process.env.ENFORCE_HTTPS === '1'){
  app.use((req,res,next)=>{
    if (req.secure || req.headers['x-forwarded-proto'] === 'https') return next();
    return res.redirect(301, 'https://' + req.headers.host + req.originalUrl);
  });
}

// CORS: allow origins configured in ALLOWED_ORIGINS (comma-separated)
const allowed = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: function(origin, callback){
    if(!origin) return callback(null, true);
    if(allowed.length === 0 || allowed.indexOf(origin) !== -1) return callback(null, true);
    return callback(new Error('CORS not allowed for origin ' + origin));
  },
  credentials: true
}));

// Use built-in body parser
app.use(express.json({limit: BODY_LIMIT}));
app.use(express.urlencoded({extended: false, limit: BODY_LIMIT}));

// Health check
app.get('/healthz', (req, res) => res.json({status: 'ok'}));

// Serve static files from /public only
app.use(express.static(path.join(__dirname, 'public'), {
  dotfiles: 'ignore',
  etag: true,
  maxAge: isProd ? '1h' : 0
}));

const db = adminModule.db;
const auth = adminModule.admin.auth();
if (!db) console.warn('Warning: Firestore not initialized. Check Firebase Admin credentials.');

// CONFIG - secrets must be provided via environment variables
const RECAPTCHA_SECRET = process.env.RECAPTCHA_SECRET;
const RECAPTCHA_SITE_KEY = process.env.RECAPTCHA_SITE_KEY;
const RECAPTCHA_VERSION = (process.env.RECAPTCHA_VERSION || 'v2').toLowerCase();
const RECAPTCHA_ACTION = process.env.RECAPTCHA_ACTION || 'complete_task';
const RECAPTCHA_MIN_SCORE = parseFloat(process.env.RECAPTCHA_MIN_SCORE || '0.3');
const RECAPTCHA_ALLOWED_HOSTNAMES = (process.env.RECAPTCHA_ALLOWED_HOSTNAMES || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);
const RECAPTCHA_TOKEN_MIN_LEN = parseInt(process.env.RECAPTCHA_TOKEN_MIN_LEN || '20', 10);
if (!RECAPTCHA_SECRET) console.warn('Warning: RECAPTCHA_SECRET is not set. Set via .env or environment.');
const COOLDOWN_SECONDS = parseInt(process.env.COOLDOWN_SECONDS || '60', 10);
const MIN_WITHDRAW_POINTS = parseInt(process.env.MIN_WITHDRAW_POINTS || '10', 10);
const MAX_WITHDRAW_POINTS = parseInt(process.env.MAX_WITHDRAW_POINTS || '100000', 10);
const MAX_ID_TOKEN_LEN = parseInt(process.env.MAX_ID_TOKEN_LEN || '6000', 10);
const ALLOWED_REDIRECT_HOSTS = (process.env.ALLOWED_REDIRECT_HOSTS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

// Points awarded per task
const TASK_POINTS = { ad: 10, short: 20, shopee: 30 };
// Conversion: 1 point = POINT_TO_VND VND
const POINT_TO_VND = 100;

// Verify reCAPTCHA token using Google's API
async function verifyCaptcha(token, ip){
  if (!RECAPTCHA_SECRET) return false;
  const tokenStr = String(token || '');
  if (tokenStr.length < RECAPTCHA_TOKEN_MIN_LEN) return false;
  try{
    const params = new URLSearchParams();
    params.append('secret', RECAPTCHA_SECRET);
    params.append('response', tokenStr);
    if (ip) params.append('remoteip', ip);
    const res = await axios.post('https://www.google.com/recaptcha/api/siteverify', params);
    const isV3 = RECAPTCHA_VERSION === 'v3';
    const scoreOk = !isV3 || (res.data.score !== undefined && res.data.score >= RECAPTCHA_MIN_SCORE);
    const actionOk = !isV3 || (!res.data.action || res.data.action === RECAPTCHA_ACTION);
    const hostnameOk = RECAPTCHA_ALLOWED_HOSTNAMES.length === 0 || RECAPTCHA_ALLOWED_HOSTNAMES.includes(res.data.hostname);
    return res.data && res.data.success && scoreOk && actionOk && hostnameOk;
  }catch(err){
    console.error('Captcha verify error', err.message);
    return false;
  }
}

// Middleware: verify Firebase ID token in Authorization header
async function verifyAuth(req, res, next){
  try{
    const authHeader = req.headers.authorization || '';
    const match = authHeader.match(/Bearer\s+(.*)/i);
    if(!match) return res.status(401).json({message:'Missing Authorization token'});
    const idToken = match[1];
    if (idToken.length > MAX_ID_TOKEN_LEN) return res.status(400).json({message:'Token too large'});
    const decoded = await auth.verifyIdToken(idToken);
    req.uid = decoded.uid;
    next();
  }catch(err){
    console.error('Auth error', err && err.message ? err.message : err);
    return res.status(401).json({message:'Invalid auth token'});
  }
}

// Basic rate limiter for API routes
const apiLimiter = rateLimit({ windowMs: 15*60*1000, max: 200, standardHeaders: true, legacyHeaders: false });
app.use('/api/', apiLimiter);

// Stricter rate limiter for auth-sensitive endpoints
const authLimiter = rateLimit({ windowMs: 15*60*1000, max: 60, standardHeaders: true, legacyHeaders: false });
app.use('/api/withdraw', authLimiter);
app.use('/api/complete-task', authLimiter);
const captchaLimiter = rateLimit({ windowMs: 15*60*1000, max: 80, standardHeaders: true, legacyHeaders: false });
app.use('/api/verify-captcha', captchaLimiter);

function requireDb(req, res, next){
  if (!db) return res.status(503).json({message:'Service unavailable'});
  return next();
}
app.use('/api', requireDb);

// Helper: get user doc reference
function userRef(uid){ return db.collection('users').doc(uid); }

// POST /api/complete-task
app.post('/api/complete-task', verifyAuth, async (req,res)=>{
  const { taskType, captchaToken } = req.body || {};
  if(!taskType || !TASK_POINTS[taskType]) return res.status(400).json({message:'Invalid taskType'});
  if(!captchaToken) return res.status(400).json({message:'Missing captcha token'});

  // Verify captcha
  const captchaOk = await verifyCaptcha(captchaToken, req.ip);
  if(!captchaOk) return res.status(400).json({message:'Captcha verification failed'});

  const uid = req.uid;
  const now = Date.now();

  // Firestore transaction: check cooldown + update points + history
  try{
    const result = await db.runTransaction(async tx => {
      const uDoc = await tx.get(userRef(uid));
      let userData = uDoc.exists ? uDoc.data() : {points:0, lastCompleted:{}};
      userData.points = userData.points || 0;
      userData.lastCompleted = userData.lastCompleted || {};

      const last = userData.lastCompleted[taskType] || 0;
      if(now - last < COOLDOWN_SECONDS*1000){
        const remaining = Math.ceil((COOLDOWN_SECONDS*1000 - (now-last))/1000);
        throw {code:'COOLDOWN', remaining};
      }

      const gained = TASK_POINTS[taskType] || 0;
      userData.points += gained;
      userData.lastCompleted[taskType] = now;

      tx.set(userRef(uid), userData, {merge:true});
      const histRef = db.collection('history').doc();
      tx.set(histRef, {userId: uid, type: taskType, points: gained, timestamp: now});

      return {points: userData.points, gained};
    });

    return res.json({points: result.points, gained: result.gained});
  }catch(err){
    if(err && err.code === 'COOLDOWN') return res.status(429).json({message:'Cooldown active', remaining: err.remaining});
    console.error('Transaction error', err);
    return res.status(500).json({message:'Internal error'});
  }
});

// POST /api/withdraw
app.post('/api/withdraw', verifyAuth, async (req,res)=>{
  const rawPoints = (req.body || {}).points;
  const points = Number.parseInt(rawPoints, 10);
  const uid = req.uid;
  if(!Number.isInteger(points) || points <= 0) return res.status(400).json({message:'Invalid points'});
  if(points < MIN_WITHDRAW_POINTS) return res.status(400).json({message:'Minimum withdraw is ' + MIN_WITHDRAW_POINTS + ' points'});
  if(points > MAX_WITHDRAW_POINTS) return res.status(400).json({message:'Withdraw exceeds limit'});
  try{
    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(userRef(uid));
      const userData = snap.exists ? snap.data() : {points:0};
      if((userData.points || 0) < points) throw {code:'INSUFFICIENT'};
      const newPoints = (userData.points || 0) - points;
      tx.set(userRef(uid), {points: newPoints}, {merge:true});
      const histRef = db.collection('history').doc();
      tx.set(histRef, {userId: uid, type: 'withdraw', points: -points, vnd: points * POINT_TO_VND, timestamp: Date.now()});
      return {points: newPoints};
    });
    return res.json({points: result.points, vnd: points * POINT_TO_VND});
  }catch(err){
    if(err && err.code === 'INSUFFICIENT') return res.status(400).json({message:'Không đủ điểm'});
    console.error(err);
    return res.status(500).json({message:'Internal error'});
  }
});

// GET /api/profile
app.get('/api/profile', verifyAuth, async (req,res)=>{
  const uid = req.uid;
  try{
    const snap = await userRef(uid).get();
    const data = snap.exists ? snap.data() : {points:0, lastCompleted:{}};
    const historySnap = await db.collection('history').where('userId','==',uid).orderBy('timestamp','desc').limit(20).get();
    const history = [];
    historySnap.forEach(d=>history.push(d.data()));
    return res.json({points: data.points || 0, lastCompleted: data.lastCompleted || {}, history});
  }catch(err){
    console.error(err);
    return res.status(500).json({message:'Internal error'});
  }
});

// POST /api/verify-captcha - safe backend endpoint to verify token
app.post('/api/verify-captcha', async (req, res) => {
  const {token} = req.body || {};
  if (!token) return res.status(400).json({message: 'Missing token'});
  try{
    const ok = await verifyCaptcha(token, req.ip);
    return res.json({success: !!ok});
  }catch(err){
    console.error('verify-captcha', err);
    return res.status(500).json({message:'Internal error'});
  }
});

// Public endpoint: return safe client-side config (no secrets)
app.get('/config', (req, res) => {
  const cfg = {
    firebase: {
      apiKey: process.env.FIREBASE_API_KEY || null,
      authDomain: process.env.FIREBASE_AUTH_DOMAIN || null,
      databaseURL: process.env.FIREBASE_DATABASE_URL || null,
      projectId: process.env.FIREBASE_PROJECT_ID || null,
      storageBucket: process.env.FIREBASE_STORAGE_BUCKET || null,
      messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID || null,
      appId: process.env.FIREBASE_APP_ID || null,
      measurementId: process.env.FIREBASE_MEASUREMENT_ID || null
    },
    recaptchaSiteKey: RECAPTCHA_SITE_KEY || null,
    shortLink: process.env.SHORT_LINK || null,
    shopeeLink: process.env.SHOPEE_LINK || null,
    allowedRedirectHosts: ALLOWED_REDIRECT_HOSTS
  };
  res.set('Cache-Control', 'no-store');
  res.json(cfg);
});

// CORS error handler
app.use((err, req, res, next) => {
  if (err && err.message && err.message.startsWith('CORS')) {
    return res.status(403).json({message: 'CORS blocked'});
  }
  return next(err);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=>console.log('Server running on port', PORT));
