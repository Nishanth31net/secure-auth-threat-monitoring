const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { DatabaseSync } = require('node:sqlite');
const { randomBytes, scryptSync, timingSafeEqual } = require('node:crypto');
const path = require('node:path');

const PORT = Number(process.env.PORT || 5000);
const secret = process.env.SESSION_SECRET || '';
const adminPassword = process.env.ADMIN_PASSWORD || '';
if (secret.length < 32 || secret.startsWith('REPLACE_') ||
    adminPassword.length < 12 || adminPassword.length > 128 || adminPassword.startsWith('REPLACE_')) {
  throw new Error('Set a random SESSION_SECRET (32+ characters) and your own ADMIN_PASSWORD (12–128 characters) in .env');
}

const db = new DatabaseSync(path.join(__dirname, 'secureauth.db'));
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL,
    event TEXT NOT NULL, created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS logs_event_time ON logs(event, created_at);
`);

function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  return salt + ':' + scryptSync(password, salt, 64).toString('hex');
}
function verifyPassword(password, saved) {
  const [salt, hash] = saved.split(':');
  return timingSafeEqual(scryptSync(password, salt, 64), Buffer.from(hash, 'hex'));
}
const findUser = db.prepare('SELECT * FROM users WHERE username = ?');
const insertUser = db.prepare('INSERT INTO users VALUES (?, ?, ?)');
if (!findUser.get('admin')) insertUser.run('admin', hashPassword(adminPassword), 'admin');
const dummyHash = hashPassword(randomBytes(32).toString('hex'));
const insertLog = db.prepare('INSERT INTO logs(username,event,created_at) VALUES (?,?,?)');
function log(username, event) {
  insertLog.run(username, event, new Date().toISOString());
}

const app = express();
app.use(helmet({contentSecurityPolicy: {directives: {"upgrade-insecure-requests": null}}}));
app.use(express.json({ limit: '4kb' }));
app.use(session({
  secret, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', maxAge: 30 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (req.method === 'POST') {
    const origin = req.get('origin');
const allowedOrigins = [
    `http://localhost:${PORT}`,
    `http://127.0.0.1:${PORT}`
];

if ((origin && !allowedOrigins.includes(origin)) ||
    !req.is('application/json')) {
    return res.status(403).json({
        message: 'Invalid request.'
    });
}
  }
  next();
});
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 25,
  standardHeaders: true, legacyHeaders: false, message: {message: 'Too many requests. Try again later.'} });
function credentials(req) {
  const {username, password} = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' ||
      !/^[a-zA-Z0-9_]{3,32}$/.test(username) || password.length < 12 || password.length > 128) return null;
  return {username: username.toLowerCase(), password};
}
app.post('/api/register', authLimit, (req, res) => {
  const data = credentials(req);
  if (!data) return res.status(400).json({message: 'Use a 3–32 character username and a 12–128 character password.'});
  if (findUser.get(data.username)) return res.status(409).json({message: 'Username unavailable.'});
  insertUser.run(data.username, hashPassword(data.password), 'user');
  log(data.username, 'REGISTER');
  res.status(201).json({message: 'Account created. Sign in now.'});
});
app.post('/api/login', authLimit, (req, res) => {
  const data = credentials(req);
  if (!data) return res.status(400).json({message: 'Invalid credentials.'});
  const user = findUser.get(data.username);
  const valid = verifyPassword(data.password, user ? user.password_hash : dummyHash);
  if (!user || !valid) {
    log(data.username, 'FAILED_LOGIN');
    return res.status(401).json({message: 'Invalid credentials.'});
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({message: 'Login unavailable.'});
    req.session.user = {username: user.username, role: user.role};
    req.session.save(err => {
      if (err) return res.status(500).json({message: 'Login unavailable.'});
      log(user.username, 'SUCCESS_LOGIN');
      res.json({message: 'Signed in.'});
    });
  });
});
app.get('/api/me', (req, res) => res.json({user: req.session.user || null}));
app.post('/api/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({message: 'Logout unavailable.'});
    res.clearCookie('connect.sid', {path: '/', httpOnly: true, sameSite: 'strict'});
    res.json({message: 'Signed out.'});
  });
});
app.get('/api/dashboard', (req, res) => {
  if (req.session.user?.role !== 'admin') return res.status(403).json({message: 'Administrator access required.'});
  const counts = db.prepare('SELECT event, COUNT(*) AS total FROM logs GROUP BY event').all();
  const logs = db.prepare('SELECT username,event,created_at FROM logs ORDER BY id DESC LIMIT 100').all();
  const since = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const alerts = db.prepare(`SELECT username, COUNT(*) AS failures FROM logs
    WHERE event = 'FAILED_LOGIN' AND created_at >= ? GROUP BY username HAVING COUNT(*) >= 5`).all(since);
  res.json({counts, logs, alerts});
});
app.use((err, req, res, next) => {
  console.error('Request failed:', err.name);
  res.status(err.status === 400 ? 400 : 500).json({message: 'Unable to process request.'});
});
app.listen(PORT, '127.0.0.1', (error) => {
    if (error) {
        console.error('Server startup failed:', error);
        process.exit(1);
    }

    console.log(`SecureAuth: http://127.0.0.1:${PORT}`);
    console.log('Server is running successfully');
});
