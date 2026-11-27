const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const app = express();
const db = new Database('sims.db');
const JWT_SECRET = 'CHANGE_THIS_TO_A_LONG_RANDOM_STRING';

app.use(cors());
app.use(express.json({ limit: '5mb' }));

/* ---------- Schema ---------- */
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','teacher')),
    class_name TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sn TEXT,
    name TEXT,
    gender TEXT,
    class_name TEXT,
    data TEXT NOT NULL,
    updated_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
  );
  CREATE TABLE IF NOT EXISTS login_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    role TEXT,
    time TEXT NOT NULL
  );
`);

// Seed default admin once
const adminExists = db.prepare("SELECT id FROM users WHERE role='admin'").get();
if (!adminExists) {
  const hash = bcrypt.hashSync('admin123', 10);
  db.prepare(`INSERT INTO users (username,password_hash,full_name,role)
              VALUES (?,?,?,?)`).run('admin', hash, 'Administrator', 'admin');
  console.log('✅ Default admin created: admin / admin123');
}

// ---------- Auth middleware ----------
function auth(requiredRole) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'No token' });
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (requiredRole && payload.role !== requiredRole) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      req.user = payload;
      next();
    } catch {
      res.status(401).json({ error: 'Invalid token' });
    }
  };
}

/* ============================================================
   AUTH — SINGLE login handler with built-in logging
   ============================================================ */
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role,
      fullName: user.full_name, className: user.class_name || '' },
    JWT_SECRET, { expiresIn: '12h' }
  );

  // Log the login (persisted in DB now, not in-memory)
  db.prepare('INSERT INTO login_log (username, role, time) VALUES (?, ?, ?)')
    .run(user.username, user.role, new Date().toISOString());

  res.json({
    token,
    user: {
      username: user.username,
      role: user.role,
      fullName: user.full_name,
      className: user.class_name || ''
    }
  });
});

app.get('/api/login-log', auth('admin'), (req, res) => {
  const rows = db.prepare(
    'SELECT username AS user, role, time FROM login_log ORDER BY id DESC LIMIT 100'
  ).all();
  res.json({ log: rows });
});

/* ---------- Account management (admin only) ---------- */
app.get('/api/accounts', auth('admin'), (req, res) => {
  const rows = db.prepare(
    'SELECT id,username,full_name,role,class_name,created_at FROM users'
  ).all();
  res.json(rows);
});

app.post('/api/accounts', auth('admin'), (req, res) => {
  const { username, password, fullName, className, role } = req.body;
  if (!username || !password || !fullName) {
    return res.status(400).json({ error: 'Missing fields' });
  }
  try {
    db.prepare(`INSERT INTO users (username,password_hash,full_name,role,class_name)
                VALUES (?,?,?,?,?)`).run(
      username.toLowerCase(),
      bcrypt.hashSync(password, 10),
      fullName,
      role || 'teacher',
      className || null
    );
    res.json({ success: true });
  } catch (e) {
    res.status(400).json({ error: 'Username already exists' });
  }
});

app.delete('/api/accounts/:id', auth('admin'), (req, res) => {
  db.prepare('DELETE FROM users WHERE id=? AND role!="admin"').run(req.params.id);
  res.json({ success: true });
});

app.post('/api/accounts/:id/reset-password', auth('admin'), (req, res) => {
  const { password } = req.body;
  db.prepare('UPDATE users SET password_hash=? WHERE id=?')
    .run(bcrypt.hashSync(password, 10), req.params.id);
  res.json({ success: true });
});

/* ============================================================
   STUDENTS
   ============================================================ */
let lastChangeTime = Date.now();

app.get('/api/students', auth(), (req, res) => {
  const rows = db.prepare('SELECT id, sn, name, gender, class_name, data, updated_at FROM students').all();
  const students = rows.map(r => ({ ...JSON.parse(r.data), _id: r.id }));
  res.json({ students, serverTime: lastChangeTime });
});

app.post('/api/students', auth(), (req, res) => {
  const { students: incoming } = req.body;
  if (!Array.isArray(incoming)) return res.status(400).json({ error: 'students[] required' });

  const upsert = db.prepare(`
    INSERT INTO students (sn, name, gender, class_name, data, updated_at)
    VALUES (@sn,@name,@gender,@className,@data,datetime('now'))
    ON CONFLICT(id) DO UPDATE SET
      sn=excluded.sn, name=excluded.name, gender=excluded.gender,
      class_name=excluded.class_name, data=excluded.data,
      updated_at=datetime('now')
  `);
  const updateById = db.prepare(`
    UPDATE students SET sn=?,name=?,gender=?,class_name=?,data=?,updated_at=datetime('now')
    WHERE id=?
  `);

  db.transaction(() => {
    incoming.forEach(s => {
      const blob = JSON.stringify(s);
      if (s._id) {
        updateById.run(s.sn, s.name, s.gender, s.className, blob, s._id);
      } else {
        const info = upsert.run({ sn: s.sn, name: s.name, gender: s.gender,
                                  className: s.className, data: blob });
        s._id = info.lastInsertRowid;
      }
    });
  })();

  lastChangeTime = Date.now();
  res.json({ success: true, serverTime: lastChangeTime });
});

app.delete('/api/students/:id', auth(), (req, res) => {
  db.prepare('DELETE FROM students WHERE id=?').run(req.params.id);
  lastChangeTime = Date.now();
  res.json({ success: true });
});

/* ---------- Settings ---------- */
app.get('/api/settings', auth(), (req, res) => {
  const rows = db.prepare('SELECT key,value FROM settings').all();
  const obj = {};
  rows.forEach(r => obj[r.key] = JSON.parse(r.value));
  res.json(obj);
});

app.put('/api/settings', auth('admin'), (req, res) => {
  const stmt = db.prepare(`INSERT INTO settings (key,value) VALUES (?,?)
                           ON CONFLICT(key) DO UPDATE SET value=excluded.value`);
  Object.entries(req.body).forEach(([k, v]) => stmt.run(k, JSON.stringify(v)));
  lastChangeTime = Date.now();
  res.json({ success: true });
});

/* ---------- Change check for polling ---------- */
app.get('/api/changes', auth(), (req, res) => {
  res.json({ serverTime: lastChangeTime });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 SIMS API on http://localhost:${PORT}`));