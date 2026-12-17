const express = require('express');
const { Pool }  = require('pg');
const { v4: uuidv4 } = require('uuid');
const crypto    = require('crypto');
const cors      = require('cors');
const path      = require('path');
const fs        = require('fs');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Admin secret ─────────────────────────────────────────────
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'change-me-in-production';

// ── Database ─────────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes('railway')
    ? { rejectUnauthorized: false }
    : false
});

// ── Find admin.html ──────────────────────────────────────────
// Check both root and public/ so it works no matter where the
// file landed in the repo
function findAdmin() {
  const tryPaths = [
    path.join(__dirname, 'admin.html'),
    path.join(__dirname, 'public', 'admin.html')
  ];
  for (const p of tryPaths) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

// ── Middleware ────────────────────────────────────────────────
app.use(cors());
app.use(express.json());

// Serve static from both root AND public/ (whichever exists)
app.use(express.static(__dirname));
if (fs.existsSync(path.join(__dirname, 'public'))) {
  app.use(express.static(path.join(__dirname, 'public')));
}

function adminAuth(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || auth !== `Bearer ${ADMIN_SECRET}`) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

// ── Init DB ──────────────────────────────────────────────────
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS keys (
      id          SERIAL PRIMARY KEY,
      key         VARCHAR(64) UNIQUE NOT NULL,
      label       VARCHAR(128) DEFAULT '',
      duration    INTEGER NOT NULL,
      created_at  TIMESTAMPTZ DEFAULT NOW(),
      expires_at  TIMESTAMPTZ,
      hwid        VARCHAR(128) DEFAULT NULL,
      status      VARCHAR(16) DEFAULT 'active',
      used_at     TIMESTAMPTZ DEFAULT NULL,
      uses        INTEGER DEFAULT 0
    );
  `);
  console.log('[db] tables ready');
}

// ── Generate key string ──────────────────────────────────────
function generateKey() {
  const hex = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `OFFSET-${hex.slice(0,4)}-${hex.slice(4,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}`;
}

// ══════════════════════════════════════════════════════════════
//  ADMIN ROUTES
// ══════════════════════════════════════════════════════════════

app.post('/api/admin/keys', adminAuth, async (req, res) => {
  try {
    const { count = 1, duration = '30d', label = '' } = req.body;
    let seconds = -1;
    if (duration !== 'lifetime') {
      const match = duration.match(/^(\d+)(h|d)$/);
      if (!match) return res.status(400).json({ error: 'invalid duration format. use: 1h,12h,1d,7d,30d,90d,365d,lifetime' });
      const num  = parseInt(match[1]);
      const unit = match[2];
      seconds = unit === 'h' ? num * 3600 : num * 86400;
    }
    const created = [];
    for (let i = 0; i < Math.min(count, 100); i++) {
      const key = generateKey();
      const result = await pool.query(
        `INSERT INTO keys (key, label, duration) VALUES ($1, $2, $3) RETURNING *`,
        [key, label, seconds]
      );
      created.push(result.rows[0]);
    }
    res.json({ created: created.length, keys: created });
  } catch (err) {
    console.error('[admin/keys]', err);
    res.status(500).json({ error: 'failed to create keys' });
  }
});

app.get('/api/admin/keys', adminAuth, async (req, res) => {
  try {
    const { status, limit = 50, offset = 0 } = req.query;
    let query = 'SELECT * FROM keys';
    const params = [];
    if (status) {
      query += ' WHERE status = $1';
      params.push(status);
    }
    query += ` ORDER BY created_at DESC LIMIT $${params.length+1} OFFSET $${params.length+2}`;
    params.push(parseInt(limit), parseInt(offset));
    const result = await pool.query(query, params);
    let countQuery = 'SELECT COUNT(*) FROM keys';
    if (status) countQuery += ` WHERE status = $1`;
    const countResult = await pool.query(countQuery, status ? [status] : []);
    res.json({
      total: parseInt(countResult.rows[0].count),
      keys: result.rows
    });
  } catch (err) {
    console.error('[admin/list]', err);
    res.status(500).json({ error: 'failed to list keys' });
  }
});

app.delete('/api/admin/keys/:key', adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE keys SET status = 'revoked' WHERE key = $1 RETURNING *`,
      [req.params.key]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'key not found' });
    res.json({ revoked: result.rows[0] });
  } catch (err) {
    console.error('[admin/revoke]', err);
    res.status(500).json({ error: 'failed to revoke key' });
  }
});

app.post('/api/admin/keys/:key/reset-hwid', adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE keys SET hwid = NULL WHERE key = $1 RETURNING *`,
      [req.params.key]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'key not found' });
    res.json({ reset: result.rows[0] });
  } catch (err) {
    console.error('[admin/reset-hwid]', err);
    res.status(500).json({ error: 'failed to reset hwid' });
  }
});

app.get('/api/admin/stats', adminAuth, async (req, res) => {
  try {
    const stats = await pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE status = 'active') AS active,
        COUNT(*) FILTER (WHERE status = 'expired') AS expired,
        COUNT(*) FILTER (WHERE status = 'revoked') AS revoked,
        COUNT(*) FILTER (WHERE hwid IS NOT NULL) AS bound,
        COUNT(*) AS total
      FROM keys
    `);
    res.json(stats.rows[0]);
  } catch (err) {
    console.error('[admin/stats]', err);
    res.status(500).json({ error: 'failed to get stats' });
  }
});

// ══════════════════════════════════════════════════════════════
//  CLIENT VALIDATION ROUTE
// ══════════════════════════════════════════════════════════════

app.post('/api/validate', async (req, res) => {
  try {
    const { key, hwid } = req.body;
    if (!key) return res.json({ valid: false, reason: 'no key provided' });
    const result = await pool.query('SELECT * FROM keys WHERE key = $1', [key]);
    if (result.rows.length === 0) {
      return res.json({ valid: false, reason: 'invalid key' });
    }
    const row = result.rows[0];
    if (row.status === 'revoked') {
      return res.json({ valid: false, reason: 'key revoked' });
    }
    if (row.expires_at && new Date(row.expires_at) < new Date()) {
      await pool.query(`UPDATE keys SET status = 'expired' WHERE id = $1`, [row.id]);
      return res.json({ valid: false, reason: 'key expired' });
    }
    if (row.hwid && hwid && row.hwid !== hwid) {
      return res.json({ valid: false, reason: 'key bound to different hardware' });
    }
    const updates = [];
    const params  = [];
    let paramIdx  = 1;
    if (!row.hwid && hwid) {
      updates.push(`hwid = $${paramIdx++}`);
      params.push(hwid);
    }
    if (!row.expires_at && row.duration > 0) {
      updates.push(`expires_at = NOW() + INTERVAL '${row.duration} seconds'`);
    }
    if (!row.used_at) {
      updates.push(`used_at = NOW()`);
    }
    updates.push(`uses = uses + 1`);
    if (updates.length > 0) {
      params.push(row.id);
      await pool.query(
        `UPDATE keys SET ${updates.join(', ')} WHERE id = $${paramIdx}`,
        params
      );
    }
    let remaining = -1;
    let expiresAt = null;
    if (row.duration > 0) {
      if (row.expires_at) {
        remaining = Math.max(0, Math.floor((new Date(row.expires_at) - new Date()) / 1000));
        expiresAt = row.expires_at;
      } else {
        remaining = row.duration;
        expiresAt = new Date(Date.now() + row.duration * 1000).toISOString();
      }
    }
    res.json({
      valid: true,
      reason: 'valid',
      expires_at: expiresAt,
      remaining: remaining,
      lifetime: row.duration === -1,
      label: row.label
    });
  } catch (err) {
    console.error('[validate]', err);
    res.json({ valid: false, reason: 'server error' });
  }
});

// ── Admin panel routes (both /admin and /admin.html) ─────────
app.get('/admin', (req, res) => {
  const adminPath = findAdmin();
  if (adminPath) {
    res.sendFile(adminPath);
  } else {
    res.status(404).send('admin.html not found — check that it exists in the repo root or public/ folder');
  }
});

app.get('/admin.html', (req, res) => {
  const adminPath = findAdmin();
  if (adminPath) {
    res.sendFile(adminPath);
  } else {
    res.status(404).send('admin.html not found — check that it exists in the repo root or public/ folder');
  }
});

// ── Debug: list files at startup ─────────────────────────────
function listDeployFiles() {
  console.log('[deploy] files in __dirname:');
  try {
    const files = fs.readdirSync(__dirname);
    files.forEach(f => {
      const stat = fs.statSync(path.join(__dirname, f));
      console.log(`  ${stat.isDirectory() ? '[DIR]' : '     '} ${f}`);
    });
    if (files.includes('public')) {
      console.log('[deploy] files in public/:');
      const pubFiles = fs.readdirSync(path.join(__dirname, 'public'));
      pubFiles.forEach(f => console.log(`       ${f}`));
    }
  } catch (e) {
    console.log('[deploy] could not list files:', e.message);
  }
  const ap = findAdmin();
  console.log(`[deploy] admin.html found at: ${ap || 'NOWHERE — will 404!'}`);
}

// ── Start ────────────────────────────────────────────────────
listDeployFiles();
initDB().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[offset] server live on :${PORT}`);
  });
}).catch(err => {
  console.error('[offset] failed to start:', err);
  process.exit(1);
});
