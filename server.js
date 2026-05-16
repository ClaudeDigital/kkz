const express = require('express');
const Database = require('better-sqlite3');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const PDFDocument = require('pdfkit');

const app = express();
const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'kkz-ditari-2026-secret';
const DB_PATH = path.join(__dirname, 'data', 'kkz.db');
const UPLOADS_DIR = path.join(__dirname, 'uploads', 'photos');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    municipality TEXT DEFAULT '',
    role TEXT DEFAULT 'Anëtar KKZ',
    created_at TEXT DEFAULT (datetime('now', 'localtime'))
  );
  CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS photos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    caption TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now', 'localtime')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

app.use(express.json({ limit: '1mb' }));
app.use('/uploads', express.static(UPLOADS_DIR));
app.use(express.static(path.join(__dirname, 'public')));

const storage = multer.diskStorage({
  destination: UPLOADS_DIR,
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || '.jpg';
    cb(null, `${Date.now()}-${Math.random().toString(36).substr(2, 8)}${ext}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/')) cb(null, true);
    else cb(new Error('Vetëm imazhe lejohen'));
  }
});

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Pa autorizim' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token i pavlefshëm' });
  }
}

function nowLocal() {
  return new Date().toISOString().replace('T', ' ').slice(0, 19);
}

// ── AUTH ──────────────────────────────────────────────────
app.post('/api/auth/register', (req, res) => {
  const { name, email, password, municipality, role } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'Emri, email-i dhe fjalëkalimi janë të detyrueshme' });
  try {
    const hash = bcrypt.hashSync(password, 10);
    const r = db.prepare(
      'INSERT INTO users (name, email, password_hash, municipality, role) VALUES (?, ?, ?, ?, ?)'
    ).run(name.trim(), email.trim().toLowerCase(), hash, municipality || '', role || 'Anëtar KKZ');
    const user = db.prepare('SELECT id, name, email, municipality, role, created_at FROM users WHERE id = ?').get(r.lastInsertRowid);
    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user });
  } catch (e) {
    if (e.message.includes('UNIQUE'))
      return res.status(400).json({ error: 'Ky email është regjistruar tashmë' });
    res.status(500).json({ error: 'Gabim serveri' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email?.trim().toLowerCase());
  if (!user || !bcrypt.compareSync(password, user.password_hash))
    return res.status(401).json({ error: 'Email ose fjalëkalim i gabuar' });
  const { password_hash, ...safe } = user;
  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: safe });
});

app.get('/api/auth/me', auth, (req, res) => {
  const user = db.prepare('SELECT id, name, email, municipality, role, created_at FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'Përdoruesi nuk u gjet' });
  res.json(user);
});

app.put('/api/auth/profile', auth, (req, res) => {
  const { name, municipality, role } = req.body;
  if (!name) return res.status(400).json({ error: 'Emri është i detyrueshëm' });
  db.prepare('UPDATE users SET name = ?, municipality = ?, role = ? WHERE id = ?')
    .run(name.trim(), municipality || '', role || 'Anëtar KKZ', req.user.id);
  const user = db.prepare('SELECT id, name, email, municipality, role, created_at FROM users WHERE id = ?').get(req.user.id);
  res.json(user);
});

// ── NOTES ─────────────────────────────────────────────────
app.get('/api/notes', auth, (req, res) => {
  const { date } = req.query;
  const rows = date
    ? db.prepare(`SELECT * FROM notes WHERE user_id = ? AND date(created_at) = ? ORDER BY created_at ASC`).all(req.user.id, date)
    : db.prepare(`SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC LIMIT 100`).all(req.user.id);
  res.json(rows);
});

app.post('/api/notes', auth, (req, res) => {
  const { content, created_at } = req.body;
  if (!content?.trim()) return res.status(400).json({ error: 'Shënimi nuk mund të jetë bosh' });
  const ts = created_at || nowLocal();
  const r = db.prepare('INSERT INTO notes (user_id, content, created_at) VALUES (?, ?, ?)').run(req.user.id, content.trim(), ts);
  res.json(db.prepare('SELECT * FROM notes WHERE id = ?').get(r.lastInsertRowid));
});

app.delete('/api/notes/:id', auth, (req, res) => {
  const note = db.prepare('SELECT id FROM notes WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!note) return res.status(404).json({ error: 'Shënimi nuk u gjet' });
  db.prepare('DELETE FROM notes WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// Sync offline notes (batch)
app.post('/api/sync/notes', auth, (req, res) => {
  const { notes } = req.body;
  if (!Array.isArray(notes)) return res.status(400).json({ error: 'Format i gabuar' });
  let synced = 0;
  for (const n of notes) {
    if (!n.content?.trim()) continue;
    const ts = n.created_at || nowLocal();
    db.prepare('INSERT INTO notes (user_id, content, created_at) VALUES (?, ?, ?)').run(req.user.id, n.content.trim(), ts);
    synced++;
  }
  res.json({ synced });
});

// ── PHOTOS ────────────────────────────────────────────────
app.post('/api/photos', auth, upload.single('photo'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Nuk u ngarkua asnjë foto' });
  const { caption, created_at } = req.body;
  const ts = created_at || nowLocal();
  const r = db.prepare('INSERT INTO photos (user_id, filename, caption, created_at) VALUES (?, ?, ?, ?)')
    .run(req.user.id, req.file.filename, caption?.trim() || '', ts);
  const photo = db.prepare('SELECT * FROM photos WHERE id = ?').get(r.lastInsertRowid);
  res.json({ ...photo, url: `/uploads/${photo.filename}` });
});

app.get('/api/photos', auth, (req, res) => {
  const { date } = req.query;
  const rows = date
    ? db.prepare(`SELECT * FROM photos WHERE user_id = ? AND date(created_at) = ? ORDER BY created_at ASC`).all(req.user.id, date)
    : db.prepare(`SELECT * FROM photos WHERE user_id = ? ORDER BY created_at DESC LIMIT 100`).all(req.user.id);
  res.json(rows.map(p => ({ ...p, url: `/uploads/${p.filename}` })));
});

app.delete('/api/photos/:id', auth, (req, res) => {
  const photo = db.prepare('SELECT * FROM photos WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!photo) return res.status(404).json({ error: 'Foto nuk u gjet' });
  const fp = path.join(UPLOADS_DIR, photo.filename);
  if (fs.existsSync(fp)) try { fs.unlinkSync(fp); } catch {}
  db.prepare('DELETE FROM photos WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// ── CHAT ──────────────────────────────────────────────────
app.get('/api/chat', auth, (req, res) => {
  const { after } = req.query;
  const rows = after
    ? db.prepare(`SELECT cm.*, u.name as user_name FROM chat_messages cm JOIN users u ON cm.user_id = u.id WHERE cm.id > ? ORDER BY cm.created_at ASC LIMIT 100`).all(after)
    : db.prepare(`SELECT cm.*, u.name as user_name FROM chat_messages cm JOIN users u ON cm.user_id = u.id ORDER BY cm.created_at DESC LIMIT 60`).all().reverse();
  res.json(rows);
});

app.post('/api/chat', auth, (req, res) => {
  const { content } = req.body;
  if (!content?.trim()) return res.status(400).json({ error: 'Mesazhi bosh' });
  const r = db.prepare('INSERT INTO chat_messages (user_id, content) VALUES (?, ?)').run(req.user.id, content.trim());
  const msg = db.prepare(`SELECT cm.*, u.name as user_name FROM chat_messages cm JOIN users u ON cm.user_id = u.id WHERE cm.id = ?`).get(r.lastInsertRowid);
  res.json(msg);
});

// ── PDF EXPORT ────────────────────────────────────────────
app.get('/api/export/pdf', auth, (req, res) => {
  const { date } = req.query;
  if (!date) return res.status(400).json({ error: 'Data është e detyrueshme' });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  const notes = db.prepare(`SELECT * FROM notes WHERE user_id = ? AND date(created_at) = ? ORDER BY created_at ASC`).all(req.user.id, date);
  const photos = db.prepare(`SELECT * FROM photos WHERE user_id = ? AND date(created_at) = ? ORDER BY created_at ASC`).all(req.user.id, date);

  const all = [
    ...notes.map(n => ({ type: 'note', ...n })),
    ...photos.map(p => ({ type: 'photo', ...p, fp: path.join(UPLOADS_DIR, p.filename) }))
  ].sort((a, b) => a.created_at.localeCompare(b.created_at));

  const doc = new PDFDocument({ margin: 50, size: 'A4', bufferPages: true });
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="KKZ-Ditari-${date}.pdf"`);
  doc.pipe(res);

  // Header bar
  doc.rect(0, 0, doc.page.width, 65).fill('#1e40af');
  doc.fillColor('white').font('Helvetica-Bold').fontSize(22)
     .text('KKZ DITARI', 0, 12, { align: 'center', width: doc.page.width });
  doc.font('Helvetica').fontSize(10)
     .text('Komisioni Komunal Zgjedhor — Raporti i Ditës', 0, 38, { align: 'center', width: doc.page.width });

  doc.y = 80;

  // Info section
  const infoY = doc.y;
  doc.fillColor('#1e293b').font('Helvetica-Bold').fontSize(10).text('Anëtari:', 50, infoY, { continued: true });
  doc.font('Helvetica').fillColor('#334155').text('  ' + user.name);
  doc.fillColor('#1e293b').font('Helvetica-Bold').fontSize(10).text('Roli:', 50, { continued: true });
  doc.font('Helvetica').fillColor('#334155').text('  ' + (user.role || 'Anëtar KKZ'));
  doc.fillColor('#1e293b').font('Helvetica-Bold').fontSize(10).text('Komuna:', 50, { continued: true });
  doc.font('Helvetica').fillColor('#334155').text('  ' + (user.municipality || '-'));
  doc.fillColor('#1e293b').font('Helvetica-Bold').fontSize(10).text('Data:', 50, { continued: true });
  doc.font('Helvetica').fillColor('#334155').text('  ' + date);
  doc.fillColor('#1e293b').font('Helvetica-Bold').fontSize(10).text('Shënime:', 50, { continued: true });
  doc.font('Helvetica').fillColor('#334155').text(`  ${notes.length}    `);
  doc.font('Helvetica-Bold').fillColor('#1e293b').text('Foto:', { continued: true });
  doc.font('Helvetica').fillColor('#334155').text('  ' + photos.length);

  doc.moveDown(0.8);
  doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).strokeColor('#94a3b8').stroke();
  doc.moveDown(0.8);

  if (all.length === 0) {
    doc.fillColor('#64748b').fontSize(12).text('Nuk ka shënime për këtë datë.', { align: 'center' });
  }

  for (const entry of all) {
    const t = entry.created_at.length >= 16 ? entry.created_at.slice(11, 16) : entry.created_at;

    if (entry.type === 'note') {
      if (doc.y > doc.page.height - 120) doc.addPage();
      doc.fillColor('#1e40af').font('Helvetica-Bold').fontSize(9).text(`[${t}]  `, { continued: true });
      doc.fillColor('#1e293b').font('Helvetica').fontSize(11).text(entry.content, { lineGap: 2 });
      doc.moveDown(0.4);
      doc.moveTo(50, doc.y).lineTo(doc.page.width - 50, doc.y).strokeColor('#e2e8f0').stroke();
      doc.moveDown(0.4);
    } else if (entry.type === 'photo') {
      doc.addPage();
      doc.fillColor('#1e40af').font('Helvetica-Bold').fontSize(9).text(`[${t}]`);
      if (entry.caption) {
        doc.fillColor('#475569').font('Helvetica-Oblique').fontSize(10).text(entry.caption);
      }
      doc.moveDown(0.3);
      if (fs.existsSync(entry.fp)) {
        try {
          doc.image(entry.fp, 50, doc.y, {
            fit: [doc.page.width - 100, doc.page.height - doc.y - 60],
            align: 'center'
          });
        } catch {
          doc.fillColor('#ef4444').fontSize(10).text('Foto nuk mund të shfaqet.');
        }
      } else {
        doc.fillColor('#ef4444').fontSize(10).text('Skedari i fotos nuk ekziston.');
      }
    }
  }

  // Page footers
  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    doc.fillColor('#94a3b8').font('Helvetica').fontSize(8)
       .text(`KKZ Ditari — ${user.name} — ${date} — Faqe ${i + 1} nga ${range.count}`,
             50, doc.page.height - 35, { align: 'center', width: doc.page.width - 100 });
  }

  doc.end();
});

// SPA fallback
app.get('*', (req, res) => {
  if (!req.path.startsWith('/api') && !req.path.startsWith('/uploads')) {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  }
});

app.listen(PORT, () => console.log(`KKZ Ditari running on port ${PORT}`));
