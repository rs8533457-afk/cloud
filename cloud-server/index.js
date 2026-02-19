const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const fs = require('fs');
const cors = require('cors');

const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const PORT = process.env.PORT || 4000;

const app = express();
app.use(cors());
app.use(express.json());

const dbPath = path.join(__dirname, 'data.sqlite');
const db = new sqlite3.Database(dbPath);

const storageDir = path.join(__dirname, 'storage');
if (!fs.existsSync(storageDir)) fs.mkdirSync(storageDir, { recursive: true });

// Support local-disk storage or S3/MinIO depending on environment variables.
let upload;
let s3client = null;
if (process.env.S3_BUCKET) {
  // S3/MinIO configured
  const AWS = require('aws-sdk');
  const multerS3 = require('multer-s3');
  const s3Config = { region: process.env.AWS_REGION || 'us-east-1' };
  if (process.env.S3_ENDPOINT) {
    s3Config.endpoint = process.env.S3_ENDPOINT;
    s3Config.s3ForcePathStyle = true;
  }
  if (process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY) {
    AWS.config.update({ accessKeyId: process.env.AWS_ACCESS_KEY_ID, secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY });
  }
  const s3 = new AWS.S3(s3Config);
  s3client = s3;
  upload = multer({
    storage: multerS3({
      s3: s3,
      bucket: process.env.S3_BUCKET,
      contentType: multerS3.AUTO_CONTENT_TYPE,
      key: function (req, file, cb) {
        const newName = `${Date.now()}_${Math.random().toString(36).slice(2,8)}_${file.originalname}`;
        cb(null, newName);
      }
    })
  });
} else {
  upload = multer({ dest: path.join(storageDir, 'tmp') });
}
const tmpDir = path.join(storageDir, 'tmp');
if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true });

const { execFileSync } = require('child_process');

function authenticateToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'missing token' });
  const token = auth.slice(7);
  try {
    const payload = jwt.verify(token, SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'invalid token' });
  }
}

app.post('/auth/register', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });
  const hash = await bcrypt.hash(password, 10);
  const now = Date.now();
  db.run(`INSERT INTO users (email, password, created) VALUES (?, ?, ?)`, [email, hash, now], function (err) {
    if (err) return res.status(400).json({ error: 'email already exists' });
    const token = jwt.sign({ id: this.lastID, email }, SECRET);
    res.json({ token });
  });
});

app.post('/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });
  db.get(`SELECT id, password FROM users WHERE email = ?`, [email], async (err, row) => {
    if (err || !row) return res.status(400).json({ error: 'invalid credentials' });
    const ok = await bcrypt.compare(password, row.password);
    if (!ok) return res.status(400).json({ error: 'invalid credentials' });
    const token = jwt.sign({ id: row.id, email }, SECRET);
    res.json({ token });
  });
});

app.post('/upload', authenticateToken, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'no file uploaded' });
  const userId = req.user.id;
  const origName = req.file.originalname;
  const tmpPath = req.file.path;

  // Run ClamAV scan on tmp file. Requires `clamscan` to be installed and in PATH (or use clamdscan).
  try {
    const out = execFileSync('clamscan', ['--stdout', tmpPath], { encoding: 'utf8', timeout: 120000 });
    if (out && out.includes('FOUND')) {
      // infected
      try { fs.unlinkSync(tmpPath); } catch (e) {}
      return res.status(400).json({ error: 'file infected' });
    }
  } catch (e) {
    // clamscan returns non-zero on infected files or may error. Check stdout for FOUND
    const stdout = (e.stdout || '').toString();
    if (stdout.includes('FOUND')) {
      try { fs.unlinkSync(tmpPath); } catch (er) {}
      return res.status(400).json({ error: 'file infected' });
    }
    console.error('Antivirus scan failed:', e);
    try { fs.unlinkSync(tmpPath); } catch (er) {}
    return res.status(500).json({ error: 'antivirus scan failed' });
  }

  const now = Date.now();
  const newName = `${now}_${Math.random().toString(36).slice(2,8)}_${origName}`;
  if (s3client) {
    // upload to S3 from tmp file
    const key = newName;
    const params = { Bucket: process.env.S3_BUCKET, Key: key, Body: fs.createReadStream(tmpPath), ContentType: req.file.mimetype };
    s3client.upload(params, (err, data) => {
      try { fs.unlinkSync(tmpPath); } catch (e) {}
      if (err) { console.error('S3 upload failed', err); return res.status(500).json({ error: 'upload failed' }); }
      db.run(`INSERT INTO files (user_id, filename, storage_path, mimetype, size, uploaded) VALUES (?, ?, ?, ?, ?, ?)`,
        [userId, origName, key, req.file.mimetype, req.file.size, now], function (err) {
          if (err) return res.status(500).json({ error: 'db error' });
          res.json({ id: this.lastID, filename: origName });
        });
    });
  } else {
    const storagePath = path.join(storageDir, newName);
    try {
      fs.renameSync(tmpPath, storagePath);
    } catch (e) {
      console.error('Move to storage failed', e);
      return res.status(500).json({ error: 'storage move failed' });
    }
    db.run(`INSERT INTO files (user_id, filename, storage_path, mimetype, size, uploaded) VALUES (?, ?, ?, ?, ?, ?)`,
      [userId, origName, newName, req.file.mimetype, req.file.size, now], function (err) {
        if (err) return res.status(500).json({ error: 'db error' });
        res.json({ id: this.lastID, filename: origName });
      });
  }
});

app.get('/files', authenticateToken, (req, res) => {
  const userId = req.user.id;
  db.all(`SELECT id, filename, storage_path, mimetype, size, uploaded FROM files WHERE user_id = ? ORDER BY uploaded DESC`, [userId], (err, rows) => {
    if (err) return res.status(500).json({ error: 'db error' });
    res.json(rows.map(r => ({ id: r.id, filename: r.filename, url: `/download/${r.storage_path}`, size: r.size, uploaded: r.uploaded })));
  });
});

app.get('/download/:file', authenticateToken, (req, res) => {
  const file = req.params.file;
  if (s3client) {
    // Generate a signed URL and redirect
    const params = { Bucket: process.env.S3_BUCKET, Key: file, Expires: 60 };
    try {
      const url = s3client.getSignedUrl('getObject', params);
      return res.redirect(url);
    } catch (e) {
      return res.status(500).send('Error generating signed URL');
    }
  } else {
    const filePath = path.join(storageDir, file);
    if (!fs.existsSync(filePath)) return res.status(404).send('Not found');
    res.sendFile(filePath);
  }
});

// Serve simple client
app.use('/', express.static(path.join(__dirname, '..', 'cloud-client')));

app.listen(PORT, () => console.log(`Cloud server listening on http://localhost:${PORT}`));
