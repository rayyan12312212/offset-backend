const express = require('express');
const { Pool }  = require('pg');
const { v4: uuidv4 } = require('uuid');
const crypto    = require('crypto');
const cors      = require('cors');
const path      = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Admin secret ─────────────────────────────────────────────
// Set ADMIN_SECRET in Railway env vars. Every admin call needs
// this in the Authorization header: Bearer <secret>
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'change-me-in-production';

// ── Database ─────────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes('railway')
    ? { rejectUnauthorized: false }
    : false
});

// ── Middleware ────────────────────────────────────────────────
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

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
      duration    INTEGER NOT NULL,          -- seconds, -1 = lifetime
      created_at  TIMESTAMPTZ DEFAULT NOW(),
      expires_at  TIMESTAMPTZ,               -- NULL = lifetime
      hwid        VARCHAR(128) DEFAULT NULL,  -- bound on first use
      status      VARCHAR(16) DEFAULT 'active',
      used_at     TIMESTAMPTZ DEFAULT NULL,
      uses        INTEGER DEFAULT 0
    );
  `);
  console.log('[db] tables ready');
}

// ── Generate key string ──────────────────────────────────────
function generateKey() {
  // Format: OFFSET-XXXX-XXXX-XXXX-XXXX
  const hex = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `OFFSET-${hex.slice(0,4)}-${hex.slice(4,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}`;
}

// ══════════════════════════════════════════════════════════════
//  ADMIN ROUTES
// ══════════════════════════════════════════════════════════════

// Create key(s)
// POST /api/admin/keys
// Body: { count: 1, duration: "7d", label: "for sam" }
// duration: "1h","12h","1d","7d","30d","90d","365d","lifetime"
app.post('/api/admin/keys', adminAuth, async (req, res) => {
  try {
    const { count = 1, duration = '30d', label = '' } = req.body;

    // Parse duration string to seconds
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

// List all keys
// GET /api/admin/keys?status=active&limit=50&offset=0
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

    // Also get total count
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

// Revoke a key
// DELETE /api/admin/keys/:key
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

// Reset HWID on a key (allow re-binding)
// POST /api/admin/keys/:key/reset-hwid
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

// Stats
// GET /api/admin/stats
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

// POST /api/validate
// Body: { key: "OFFSET-XXXX-...", hwid: "abc123" }
// Returns: { valid: true/false, reason: "...", expires_at: "...", remaining: 123456 }
app.post('/api/validate', async (req, res) => {
  try {
    const { key, hwid } = req.body;

    if (!key) return res.json({ valid: false, reason: 'no key provided' });

    const result = await pool.query('SELECT * FROM keys WHERE key = $1', [key]);
    if (result.rows.length === 0) {
      return res.json({ valid: false, reason: 'invalid key' });
    }

    const row = result.rows[0];

    // Check revoked
    if (row.status === 'revoked') {
      return res.json({ valid: false, reason: 'key revoked' });
    }

    // Check expired (if expiry was already set)
    if (row.expires_at && new Date(row.expires_at) < new Date()) {
      await pool.query(`UPDATE keys SET status = 'expired' WHERE id = $1`, [row.id]);
      return res.json({ valid: false, reason: 'key expired' });
    }

    // Check HWID binding
    if (row.hwid && hwid && row.hwid !== hwid) {
      return res.json({ valid: false, reason: 'key bound to different hardware' });
    }

    // First use — bind HWID and set expiry
    const updates = [];
    const params  = [];
    let paramIdx  = 1;

    if (!row.hwid && hwid) {
      updates.push(`hwid = $${paramIdx++}`);
      params.push(hwid);
    }

    if (!row.expires_at && row.duration > 0) {
      // Set expiry from NOW (first activation)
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

    // Calculate remaining time
    let remaining = -1; // lifetime
    let expiresAt = null;
    if (row.duration > 0) {
      if (row.expires_at) {
        remaining = Math.max(0, Math.floor((new Date(row.expires_at) - new Date()) / 1000));
        expiresAt = row.expires_at;
      } else {
        // Just activated — full duration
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

// ── Admin panel route ────────────────────────────────────────
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// ── Start ────────────────────────────────────────────────────
initDB().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[offset] server live on :${PORT}`);
  });
}).catch(err => {
  console.error('[offset] failed to start:', err);
  process.exit(1);
});
