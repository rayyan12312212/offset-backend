const express = require('express');
const { Pool }  = require('pg');
const crypto    = require('crypto');
const cors      = require('cors');

const app  = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'change-me-in-production';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes('railway')
    ? { rejectUnauthorized: false }
    : false
});

app.use(cors());
app.use(express.json());

function adminAuth(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || auth !== `Bearer ${ADMIN_SECRET}`) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

// ══════════════════════════════════════════════════════════════
//  DATABASE INIT — all tables
// ══════════════════════════════════════════════════════════════

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS keys (
      id            SERIAL PRIMARY KEY,
      key           VARCHAR(64) UNIQUE NOT NULL,
      label         VARCHAR(128) DEFAULT '',
      duration      INTEGER NOT NULL,
      max_devices   INTEGER DEFAULT 1,
      created_at    TIMESTAMPTZ DEFAULT NOW(),
      expires_at    TIMESTAMPTZ,
      hwid          VARCHAR(128) DEFAULT NULL,
      status        VARCHAR(16) DEFAULT 'active',
      used_at       TIMESTAMPTZ DEFAULT NULL,
      uses          INTEGER DEFAULT 0,
      hwid_resets   INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS logs (
      id          SERIAL PRIMARY KEY,
      key         VARCHAR(64) NOT NULL,
      hwid        VARCHAR(128),
      ip          VARCHAR(64),
      version     VARCHAR(32) DEFAULT 'unknown',
      action      VARCHAR(32) NOT NULL,
      detail      TEXT DEFAULT '',
      created_at  TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS announcements (
      id          SERIAL PRIMARY KEY,
      message     TEXT NOT NULL,
      type        VARCHAR(16) DEFAULT 'info',
      active      BOOLEAN DEFAULT true,
      created_at  TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS blacklist (
      id          SERIAL PRIMARY KEY,
      hwid        VARCHAR(128) UNIQUE NOT NULL,
      reason      VARCHAR(256) DEFAULT '',
      created_at  TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS downloads (
      id          SERIAL PRIMARY KEY,
      ip          VARCHAR(64),
      version     VARCHAR(32) DEFAULT 'unknown',
      created_at  TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  // add columns if upgrading from old schema
  const cols = [
    { table: 'keys', col: 'max_devices',  def: "ALTER TABLE keys ADD COLUMN max_devices INTEGER DEFAULT 1" },
    { table: 'keys', col: 'hwid_resets',  def: "ALTER TABLE keys ADD COLUMN hwid_resets INTEGER DEFAULT 0" },
  ];
  for (const c of cols) {
    try { await pool.query(c.def); } catch(e) { /* column exists */ }
  }

  console.log('[db] all tables ready');
}

function generateKey() {
  const hex = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `OFFSET-${hex.slice(0,4)}-${hex.slice(4,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}`;
}

function getIP(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
}

// ══════════════════════════════════════════════════════════════
//  AUTO-EXPIRE CRON — runs every 60 seconds
// ══════════════════════════════════════════════════════════════

async function autoExpire() {
  try {
    const result = await pool.query(`
      UPDATE keys SET status = 'expired'
      WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < NOW()
      RETURNING key
    `);
    if (result.rows.length > 0) {
      console.log(`[cron] expired ${result.rows.length} key(s)`);
    }
  } catch(e) { console.error('[cron] expire error:', e.message); }
}
setInterval(autoExpire, 60000);

// ══════════════════════════════════════════════════════════════
//  ADMIN — KEYS
// ══════════════════════════════════════════════════════════════

app.post('/api/admin/keys', adminAuth, async (req, res) => {
  try {
    const { count = 1, duration = '30d', label = '', max_devices = 1 } = req.body;
    let seconds = -1;
    if (duration !== 'lifetime') {
      const match = duration.match(/^(\d+)(h|d)$/);
      if (!match) return res.status(400).json({ error: 'invalid duration format' });
      const num = parseInt(match[1]);
      const unit = match[2];
      seconds = unit === 'h' ? num * 3600 : num * 86400;
    }
    const created = [];
    for (let i = 0; i < Math.min(count, 100); i++) {
      const key = generateKey();
      const result = await pool.query(
        `INSERT INTO keys (key, label, duration, max_devices) VALUES ($1, $2, $3, $4) RETURNING *`,
        [key, label, seconds, Math.max(1, Math.min(max_devices, 10))]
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
    if (status) { query += ' WHERE status = $1'; params.push(status); }
    query += ` ORDER BY created_at DESC LIMIT $${params.length+1} OFFSET $${params.length+2}`;
    params.push(parseInt(limit), parseInt(offset));
    const result = await pool.query(query, params);
    let countQuery = 'SELECT COUNT(*) FROM keys';
    if (status) countQuery += ` WHERE status = $1`;
    const countResult = await pool.query(countQuery, status ? [status] : []);
    res.json({ total: parseInt(countResult.rows[0].count), keys: result.rows });
  } catch (err) {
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
    res.status(500).json({ error: 'failed to revoke key' });
  }
});

app.post('/api/admin/keys/:key/reset-hwid', adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE keys SET hwid = NULL, hwid_resets = hwid_resets + 1 WHERE key = $1 RETURNING *`,
      [req.params.key]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'key not found' });
    await pool.query(
      `INSERT INTO logs (key, action, detail) VALUES ($1, 'hwid_reset', $2)`,
      [req.params.key, `Admin reset (total: ${result.rows[0].hwid_resets})`]
    );
    res.json({ reset: result.rows[0] });
  } catch (err) {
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
    // active users last 24h
    const active24h = await pool.query(`
      SELECT COUNT(DISTINCT hwid) AS count FROM logs
      WHERE created_at > NOW() - INTERVAL '24 hours' AND hwid IS NOT NULL
    `);
    // total downloads
    const dlCount = await pool.query(`SELECT COUNT(*) AS count FROM downloads`);
    // blacklisted
    const blCount = await pool.query(`SELECT COUNT(*) AS count FROM blacklist`);

    res.json({
      ...stats.rows[0],
      active_24h: parseInt(active24h.rows[0].count),
      downloads: parseInt(dlCount.rows[0].count),
      blacklisted: parseInt(blCount.rows[0].count)
    });
  } catch (err) {
    res.status(500).json({ error: 'failed to get stats' });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN — LOGS
// ══════════════════════════════════════════════════════════════

app.get('/api/admin/logs', adminAuth, async (req, res) => {
  try {
    const { key, hwid, limit = 50, offset = 0 } = req.query;
    let query = 'SELECT * FROM logs';
    const params = [];
    const where = [];
    if (key) { where.push(`key = $${params.length+1}`); params.push(key); }
    if (hwid) { where.push(`hwid = $${params.length+1}`); params.push(hwid); }
    if (where.length) query += ' WHERE ' + where.join(' AND ');
    query += ` ORDER BY created_at DESC LIMIT $${params.length+1} OFFSET $${params.length+2}`;
    params.push(parseInt(limit), parseInt(offset));
    const result = await pool.query(query, params);
    let countQ = 'SELECT COUNT(*) FROM logs';
    if (where.length) countQ += ' WHERE ' + where.join(' AND ');
    const countR = await pool.query(countQ, params.slice(0, where.length));
    res.json({ total: parseInt(countR.rows[0].count), logs: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'failed to get logs' });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN — ANNOUNCEMENTS
// ══════════════════════════════════════════════════════════════

app.get('/api/admin/announcements', adminAuth, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM announcements ORDER BY created_at DESC');
    res.json({ announcements: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'failed to get announcements' });
  }
});

app.post('/api/admin/announcements', adminAuth, async (req, res) => {
  try {
    const { message, type = 'info' } = req.body;
    if (!message) return res.status(400).json({ error: 'message required' });
    const result = await pool.query(
      `INSERT INTO announcements (message, type) VALUES ($1, $2) RETURNING *`,
      [message, type]
    );
    res.json({ announcement: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'failed to create announcement' });
  }
});

app.delete('/api/admin/announcements/:id', adminAuth, async (req, res) => {
  try {
    await pool.query('DELETE FROM announcements WHERE id = $1', [req.params.id]);
    res.json({ deleted: true });
  } catch (err) {
    res.status(500).json({ error: 'failed to delete announcement' });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN — BLACKLIST
// ══════════════════════════════════════════════════════════════

app.get('/api/admin/blacklist', adminAuth, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM blacklist ORDER BY created_at DESC');
    res.json({ blacklist: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'failed to get blacklist' });
  }
});

app.post('/api/admin/blacklist', adminAuth, async (req, res) => {
  try {
    const { hwid, reason = '' } = req.body;
    if (!hwid) return res.status(400).json({ error: 'hwid required' });
    const result = await pool.query(
      `INSERT INTO blacklist (hwid, reason) VALUES ($1, $2) ON CONFLICT (hwid) DO NOTHING RETURNING *`,
      [hwid, reason]
    );
    if (result.rows.length === 0) return res.json({ error: 'already blacklisted' });
    // also revoke any keys bound to this hwid
    await pool.query(`UPDATE keys SET status = 'revoked' WHERE hwid = $1 AND status = 'active'`, [hwid]);
    res.json({ blacklisted: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'failed to blacklist' });
  }
});

app.delete('/api/admin/blacklist/:id', adminAuth, async (req, res) => {
  try {
    await pool.query('DELETE FROM blacklist WHERE id = $1', [req.params.id]);
    res.json({ deleted: true });
  } catch (err) {
    res.status(500).json({ error: 'failed to remove from blacklist' });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN — USERS (active user tracking)
// ══════════════════════════════════════════════════════════════

app.get('/api/admin/users', adminAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        l.hwid,
        MAX(l.created_at) AS last_seen,
        MAX(l.ip) AS last_ip,
        MAX(l.version) AS version,
        COUNT(*) AS total_logins,
        ARRAY_AGG(DISTINCT l.key) AS keys_used
      FROM logs l
      WHERE l.hwid IS NOT NULL AND l.action = 'validate_ok'
      GROUP BY l.hwid
      ORDER BY last_seen DESC
      LIMIT 100
    `);
    res.json({ users: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'failed to get users' });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN — DOWNLOADS
// ══════════════════════════════════════════════════════════════

app.get('/api/admin/downloads', adminAuth, async (req, res) => {
  try {
    const total = await pool.query('SELECT COUNT(*) AS count FROM downloads');
    const today = await pool.query(`SELECT COUNT(*) AS count FROM downloads WHERE created_at > NOW() - INTERVAL '24 hours'`);
    const week = await pool.query(`SELECT COUNT(*) AS count FROM downloads WHERE created_at > NOW() - INTERVAL '7 days'`);
    res.json({
      total: parseInt(total.rows[0].count),
      today: parseInt(today.rows[0].count),
      week: parseInt(week.rows[0].count)
    });
  } catch (err) {
    res.status(500).json({ error: 'failed to get downloads' });
  }
});

// ══════════════════════════════════════════════════════════════
//  CLIENT — VALIDATE (with logging, blacklist check, device limit)
// ══════════════════════════════════════════════════════════════

app.post('/api/validate', async (req, res) => {
  try {
    const { key, hwid, version = 'unknown' } = req.body;
    const ip = getIP(req);

    if (!key) return res.json({ valid: false, reason: 'no key provided' });

    // blacklist check
    if (hwid) {
      const bl = await pool.query('SELECT id FROM blacklist WHERE hwid = $1', [hwid]);
      if (bl.rows.length > 0) {
        await pool.query(
          `INSERT INTO logs (key, hwid, ip, version, action, detail) VALUES ($1,$2,$3,$4,'blocked','blacklisted hwid')`,
          [key, hwid, ip, version]
        );
        return res.json({ valid: false, reason: 'hardware blacklisted' });
      }
    }

    const result = await pool.query('SELECT * FROM keys WHERE key = $1', [key]);
    if (result.rows.length === 0) {
      await pool.query(
        `INSERT INTO logs (key, hwid, ip, version, action, detail) VALUES ($1,$2,$3,$4,'invalid_key','')`,
        [key, hwid || '', ip, version]
      );
      return res.json({ valid: false, reason: 'invalid key' });
    }

    const row = result.rows[0];

    if (row.status === 'revoked') {
      await pool.query(
        `INSERT INTO logs (key, hwid, ip, version, action, detail) VALUES ($1,$2,$3,$4,'revoked','')`,
        [key, hwid || '', ip, version]
      );
      return res.json({ valid: false, reason: 'key revoked' });
    }

    if (row.expires_at && new Date(row.expires_at) < new Date()) {
      await pool.query(`UPDATE keys SET status = 'expired' WHERE id = $1`, [row.id]);
      await pool.query(
        `INSERT INTO logs (key, hwid, ip, version, action, detail) VALUES ($1,$2,$3,$4,'expired','')`,
        [key, hwid || '', ip, version]
      );
      return res.json({ valid: false, reason: 'key expired' });
    }

    // device limit check
    if (row.hwid && hwid && row.hwid !== hwid) {
      await pool.query(
        `INSERT INTO logs (key, hwid, ip, version, action, detail) VALUES ($1,$2,$3,$4,'wrong_hwid',$5)`,
        [key, hwid, ip, version, `bound to ${row.hwid.slice(0,12)}...`]
      );
      return res.json({ valid: false, reason: 'key bound to different hardware' });
    }

    // bind + activate
    const updates = [];
    const params = [];
    let paramIdx = 1;
    if (!row.hwid && hwid) { updates.push(`hwid = $${paramIdx++}`); params.push(hwid); }
    if (!row.expires_at && row.duration > 0) {
      updates.push(`expires_at = NOW() + INTERVAL '${row.duration} seconds'`);
    }
    if (!row.used_at) updates.push(`used_at = NOW()`);
    updates.push(`uses = uses + 1`);
    if (updates.length > 0) {
      params.push(row.id);
      await pool.query(`UPDATE keys SET ${updates.join(', ')} WHERE id = $${paramIdx}`, params);
    }

    // log success
    await pool.query(
      `INSERT INTO logs (key, hwid, ip, version, action, detail) VALUES ($1,$2,$3,$4,'validate_ok','')`,
      [key, hwid || '', ip, version]
    );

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

    // get active announcements
    const announcements = await pool.query(
      `SELECT message, type FROM announcements WHERE active = true ORDER BY created_at DESC LIMIT 3`
    );

    res.json({
      valid: true,
      reason: 'valid',
      expires_at: expiresAt,
      remaining,
      lifetime: row.duration === -1,
      label: row.label,
      announcements: announcements.rows
    });
  } catch (err) {
    console.error('[validate]', err);
    res.json({ valid: false, reason: 'server error' });
  }
});

// ══════════════════════════════════════════════════════════════
//  CLIENT — ANNOUNCEMENTS (public, no auth)
// ══════════════════════════════════════════════════════════════

app.get('/api/announcements', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT message, type FROM announcements WHERE active = true ORDER BY created_at DESC LIMIT 5`
    );
    res.json({ announcements: result.rows });
  } catch (err) {
    res.json({ announcements: [] });
  }
});

// ══════════════════════════════════════════════════════════════
//  CLIENT — DOWNLOAD TRACKING
// ══════════════════════════════════════════════════════════════

app.post('/api/download', async (req, res) => {
  try {
    const ip = getIP(req);
    const { version = 'unknown' } = req.body;
    await pool.query(`INSERT INTO downloads (ip, version) VALUES ($1, $2)`, [ip, version]);
    res.json({ ok: true });
  } catch (err) {
    res.json({ ok: false });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN PANEL — FULL FEATURED EMBEDDED HTML
// ══════════════════════════════════════════════════════════════

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Offset — Admin</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0a0a0a;--surface:#111;--surface2:#1a1a1a;--border:#222;--red:#e63946;--red-dim:#8b1a22;--text:#ccc;--text-dim:#666;--green:#2ecc71;--yellow:#f39c12;--blue:#3498db;--font:'Segoe UI',system-ui,-apple-system,sans-serif}
body{background:var(--bg);color:var(--text);font-family:var(--font);min-height:100vh}
.container{max-width:1060px;margin:0 auto;padding:24px}
.header{display:flex;align-items:center;justify-content:space-between;padding:16px 0;border-bottom:1px solid var(--border);margin-bottom:24px}
.header h1{font-size:20px;font-weight:600;color:#fff}
.header h1 span{color:var(--red)}
.stats-grid{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:24px}
.stat{padding:8px 14px;border-radius:8px;background:var(--surface);border:1px solid var(--border);font-size:13px}
.stat b{color:#fff;font-size:16px;display:block}
.stat small{color:var(--text-dim);font-size:11px}
.auth-bar{display:flex;gap:8px;margin-bottom:24px}
.auth-bar input{flex:1;padding:10px 14px;background:var(--surface);border:1px solid var(--border);border-radius:8px;color:#fff;font-size:14px;outline:none}
.auth-bar input:focus{border-color:var(--red)}
.auth-bar button{padding:10px 20px;background:var(--red);border:none;border-radius:8px;color:#fff;font-weight:600;cursor:pointer;font-size:14px;white-space:nowrap}
.auth-bar button:hover{background:#ff4757}
.tabs{display:flex;gap:4px;margin-bottom:20px;border-bottom:1px solid var(--border);padding-bottom:0}
.tab{padding:10px 18px;cursor:pointer;font-size:13px;font-weight:500;color:var(--text-dim);border-bottom:2px solid transparent;transition:all .15s}
.tab:hover{color:var(--text)}
.tab.active{color:var(--red);border-bottom-color:var(--red)}
.panel{display:none}
.panel.active{display:block}
.section{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:20px;margin-bottom:20px}
.section h2{font-size:15px;font-weight:600;color:#fff;margin-bottom:16px}
.create-row{display:flex;gap:8px;flex-wrap:wrap;align-items:end}
.field{display:flex;flex-direction:column;gap:4px}
.field label{font-size:11px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px}
.field select,.field input,.field textarea{padding:8px 12px;background:var(--surface2);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px;outline:none;font-family:var(--font)}
.field select:focus,.field input:focus,.field textarea:focus{border-color:var(--red)}
.field textarea{resize:vertical;min-height:60px}
.btn{padding:8px 18px;background:var(--red);border:none;border-radius:6px;color:#fff;font-weight:600;cursor:pointer;font-size:13px;transition:background .15s}
.btn:hover{background:#ff4757}
.btn-sm{padding:5px 12px;font-size:12px;border-radius:5px}
.btn-ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
.btn-ghost:hover{border-color:var(--red);color:var(--red);background:transparent}
.btn-blue{background:var(--blue)}
.btn-blue:hover{background:#2980b9}
.created-keys{background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:14px;margin-top:12px;display:none}
.created-keys h3{font-size:13px;color:var(--green);margin-bottom:8px}
.created-keys .key-line{font-family:'Consolas','Courier New',monospace;font-size:13px;color:#fff;padding:4px 0;cursor:pointer;user-select:all}
.created-keys .key-line:hover{color:var(--red)}
.table-wrap{background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow:hidden}
table{width:100%;border-collapse:collapse}
th{text-align:left;padding:12px 14px;font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--text-dim);border-bottom:1px solid var(--border);background:var(--surface2)}
td{padding:10px 14px;font-size:13px;border-bottom:1px solid var(--border)}
tr:last-child td{border-bottom:none}
tr:hover td{background:var(--surface2)}
.key-cell{font-family:'Consolas','Courier New',monospace;color:#fff;cursor:pointer;font-size:12px}
.key-cell:hover{color:var(--red)}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.badge-active{background:#2ecc7122;color:var(--green)}
.badge-expired{background:#f39c1222;color:var(--yellow)}
.badge-revoked{background:#e6394622;color:var(--red)}
.badge-info{background:#3498db22;color:var(--blue)}
.badge-warning{background:#f39c1222;color:var(--yellow)}
.badge-error{background:#e6394622;color:var(--red)}
.hwid-cell{font-family:monospace;font-size:11px;color:var(--text-dim);max-width:100px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ip-cell{font-family:monospace;font-size:12px;color:var(--text-dim)}
.actions{display:flex;gap:4px}
.pagination{display:flex;justify-content:space-between;align-items:center;padding:12px 14px;background:var(--surface2)}
.pagination span{font-size:12px;color:var(--text-dim)}
.toast{position:fixed;bottom:20px;right:20px;padding:10px 18px;background:var(--green);color:#000;border-radius:8px;font-size:13px;font-weight:600;opacity:0;transition:opacity .3s;pointer-events:none;z-index:999}
.toast.show{opacity:1}
.filters{display:flex;gap:6px;margin-bottom:16px}
.filter-btn{padding:6px 14px;border-radius:6px;border:1px solid var(--border);background:transparent;color:var(--text-dim);font-size:12px;cursor:pointer;transition:all .15s}
.filter-btn.active,.filter-btn:hover{border-color:var(--red);color:var(--red)}
.announcement-card{background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:12px 16px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center}
.announcement-card .msg{flex:1;font-size:13px}
.empty{text-align:center;padding:40px;color:var(--text-dim);font-size:13px}
@media(max-width:640px){.create-row{flex-direction:column}.field{width:100%}.header{flex-direction:column;gap:8px;align-items:flex-start}.tabs{overflow-x:auto}.stats-grid{flex-direction:column}}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1><span>Offset</span> — Admin Panel</h1>
  </div>
  <div class="auth-bar">
    <input type="password" id="secretInput" placeholder="Admin Secret" onkeydown="if(event.key==='Enter')authenticate()" />
    <button onclick="authenticate()">Connect</button>
  </div>
  <div id="mainContent" style="display:none">
    <div class="stats-grid" id="statsGrid"></div>
    <div class="tabs">
      <div class="tab active" onclick="switchTab(this,'keys')">Keys</div>
      <div class="tab" onclick="switchTab(this,'logs')">Logs</div>
      <div class="tab" onclick="switchTab(this,'users')">Users</div>
      <div class="tab" onclick="switchTab(this,'announce')">Announcements</div>
      <div class="tab" onclick="switchTab(this,'blacklist')">Blacklist</div>
    </div>

    <!-- KEYS -->
    <div class="panel active" id="panel-keys">
      <div class="section">
        <h2>Create Keys</h2>
        <div class="create-row">
          <div class="field"><label>Amount</label><input type="number" id="keyCount" value="1" min="1" max="100" style="width:70px"></div>
          <div class="field"><label>Duration</label><select id="keyDuration"><option value="1h">1 Hour</option><option value="12h">12 Hours</option><option value="1d">1 Day</option><option value="3d">3 Days</option><option value="7d" selected>7 Days</option><option value="30d">30 Days</option><option value="90d">90 Days</option><option value="365d">365 Days</option><option value="lifetime">Lifetime</option></select></div>
          <div class="field"><label>Max Devices</label><input type="number" id="keyMaxDev" value="1" min="1" max="10" style="width:70px"></div>
          <div class="field"><label>Label</label><input type="text" id="keyLabel" placeholder="optional" style="width:140px"></div>
          <button class="btn" onclick="createKeys()">Generate</button>
        </div>
        <div class="created-keys" id="createdKeys"><h3>Created — click to copy</h3><div id="createdList"></div></div>
      </div>
      <div class="filters">
        <button class="filter-btn active" onclick="filterKeys(this,'')">All</button>
        <button class="filter-btn" onclick="filterKeys(this,'active')">Active</button>
        <button class="filter-btn" onclick="filterKeys(this,'expired')">Expired</button>
        <button class="filter-btn" onclick="filterKeys(this,'revoked')">Revoked</button>
      </div>
      <div class="table-wrap">
        <table><thead><tr><th>Key</th><th>Status</th><th>Duration</th><th>Expires</th><th>HWID</th><th>Uses</th><th>Devices</th><th>Actions</th></tr></thead><tbody id="keysBody"></tbody></table>
        <div class="pagination"><span id="pageInfo"></span><div style="display:flex;gap:6px"><button class="btn btn-sm btn-ghost" id="prevBtn" onclick="prevPage()">Prev</button><button class="btn btn-sm btn-ghost" id="nextBtn" onclick="nextPage()">Next</button></div></div>
      </div>
    </div>

    <!-- LOGS -->
    <div class="panel" id="panel-logs">
      <div class="section">
        <h2>Activity Logs</h2>
        <div class="create-row" style="margin-bottom:16px">
          <div class="field"><label>Filter by Key</label><input type="text" id="logKeyFilter" placeholder="OFFSET-XXXX-..." style="width:220px"></div>
          <div class="field"><label>Filter by HWID</label><input type="text" id="logHwidFilter" placeholder="hwid..." style="width:180px"></div>
          <button class="btn btn-sm" onclick="loadLogs()">Filter</button>
        </div>
      </div>
      <div class="table-wrap">
        <table><thead><tr><th>Time</th><th>Key</th><th>Action</th><th>HWID</th><th>IP</th><th>Version</th><th>Detail</th></tr></thead><tbody id="logsBody"></tbody></table>
        <div class="pagination"><span id="logPageInfo"></span><div style="display:flex;gap:6px"><button class="btn btn-sm btn-ghost" onclick="logPrevPage()">Prev</button><button class="btn btn-sm btn-ghost" onclick="logNextPage()">Next</button></div></div>
      </div>
    </div>

    <!-- USERS -->
    <div class="panel" id="panel-users">
      <div class="section"><h2>Active Users</h2><p style="font-size:12px;color:var(--text-dim)">Tracked from validation logs. Shows unique HWIDs.</p></div>
      <div class="table-wrap">
        <table><thead><tr><th>HWID</th><th>Last Seen</th><th>Last IP</th><th>Version</th><th>Logins</th><th>Keys Used</th><th>Actions</th></tr></thead><tbody id="usersBody"></tbody></table>
      </div>
    </div>

    <!-- ANNOUNCEMENTS -->
    <div class="panel" id="panel-announce">
      <div class="section">
        <h2>Announcements</h2>
        <p style="font-size:12px;color:var(--text-dim);margin-bottom:12px">Shown to users when they validate their key in the spoofer.</p>
        <div class="create-row">
          <div class="field" style="flex:1"><label>Message</label><input type="text" id="annMsg" placeholder="e.g. Update v2.1 available" style="width:100%"></div>
          <div class="field"><label>Type</label><select id="annType"><option value="info">Info</option><option value="warning">Warning</option><option value="error">Alert</option></select></div>
          <button class="btn" onclick="createAnnouncement()">Post</button>
        </div>
      </div>
      <div id="annList"></div>
    </div>

    <!-- BLACKLIST -->
    <div class="panel" id="panel-blacklist">
      <div class="section">
        <h2>HWID Blacklist</h2>
        <p style="font-size:12px;color:var(--text-dim);margin-bottom:12px">Blacklisted HWIDs are blocked from using any key. Active keys bound to a blacklisted HWID are auto-revoked.</p>
        <div class="create-row">
          <div class="field" style="flex:1"><label>HWID</label><input type="text" id="blHwid" placeholder="hardware id" style="width:100%"></div>
          <div class="field" style="flex:1"><label>Reason</label><input type="text" id="blReason" placeholder="optional" style="width:100%"></div>
          <button class="btn" onclick="addBlacklist()">Block</button>
        </div>
      </div>
      <div class="table-wrap">
        <table><thead><tr><th>HWID</th><th>Reason</th><th>Blocked Since</th><th>Actions</th></tr></thead><tbody id="blBody"></tbody></table>
      </div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
let SECRET='';const API=window.location.origin;
let currentFilter='',currentPage=0,logPage=0;const PS=20;

function toast(m,c){const t=document.getElementById('toast');t.textContent=m;t.style.background=c||'#2ecc71';t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2000)}
function headers(){return{'Content-Type':'application/json','Authorization':'Bearer '+SECRET}}
function switchTab(el,name){document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));el.classList.add('active');document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.getElementById('panel-'+name).classList.add('active');if(name==='logs')loadLogs();if(name==='users')loadUsers();if(name==='announce')loadAnnouncements();if(name==='blacklist')loadBlacklist()}
function timeAgo(d){if(!d)return'\\u2014';const s=Math.floor((Date.now()-new Date(d))/1000);if(s<60)return s+'s ago';if(s<3600)return Math.floor(s/60)+'m ago';if(s<86400)return Math.floor(s/3600)+'h ago';return Math.floor(s/86400)+'d ago'}
function formatDuration(s){if(s===-1)return'\\u221e';if(s<3600)return Math.floor(s/60)+'m';if(s<86400)return Math.floor(s/3600)+'h';return Math.floor(s/86400)+'d'}
function formatExpiry(d,dur){if(dur===-1)return'\\u221e';if(!d)return'\\u2014';const dt=new Date(d);if(dt<new Date())return'Expired';const diff=Math.floor((dt-new Date())/1000);if(diff<3600)return Math.floor(diff/60)+'m left';if(diff<86400)return Math.floor(diff/3600)+'h left';return Math.floor(diff/86400)+'d left'}

async function authenticate(){SECRET=document.getElementById('secretInput').value;try{const r=await fetch(API+'/api/admin/stats',{headers:headers()});if(r.status===401){toast('Wrong secret','#e63946');return}document.getElementById('mainContent').style.display='block';document.getElementById('secretInput').value='\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022';loadStats();loadKeys();toast('Connected')}catch(e){toast('Connection failed','#e63946')}}

async function loadStats(){try{const r=await fetch(API+'/api/admin/stats',{headers:headers()});const s=await r.json();document.getElementById('statsGrid').innerHTML=\`
<div class="stat"><b>\${s.total}</b><small>Total Keys</small></div>
<div class="stat" style="color:var(--green)"><b>\${s.active}</b><small>Active</small></div>
<div class="stat" style="color:var(--yellow)"><b>\${s.expired}</b><small>Expired</small></div>
<div class="stat" style="color:var(--red)"><b>\${s.revoked}</b><small>Revoked</small></div>
<div class="stat"><b>\${s.bound}</b><small>Bound</small></div>
<div class="stat" style="color:var(--blue)"><b>\${s.active_24h}</b><small>Active 24h</small></div>
<div class="stat"><b>\${s.downloads}</b><small>Downloads</small></div>
<div class="stat" style="color:var(--red)"><b>\${s.blacklisted}</b><small>Blacklisted</small></div>\`}catch(e){}}

async function loadKeys(){try{let url=API+'/api/admin/keys?limit='+PS+'&offset='+(currentPage*PS);if(currentFilter)url+='&status='+currentFilter;const r=await fetch(url,{headers:headers()});const d=await r.json();document.getElementById('keysBody').innerHTML=d.keys.map(k=>'<tr><td class="key-cell" onclick="navigator.clipboard.writeText(\\''+k.key+'\\');toast(\\'Copied!\\')">'+k.key+'</td><td><span class="badge badge-'+k.status+'">'+k.status+'</span></td><td>'+formatDuration(k.duration)+'</td><td>'+formatExpiry(k.expires_at,k.duration)+'</td><td class="hwid-cell" title="'+(k.hwid||'')+'">'+(k.hwid?k.hwid.slice(0,12)+'...':'\\u2014')+'</td><td>'+k.uses+'</td><td>'+(k.max_devices||1)+'</td><td class="actions">'+(k.status==='active'?'<button class="btn btn-sm btn-ghost" onclick="revokeKey(\\''+k.key+'\\')">Revoke</button>':'')+(k.hwid?'<button class="btn btn-sm btn-ghost" onclick="resetHwid(\\''+k.key+'\\')">Reset</button>':'')+'</td></tr>').join('');const tp=Math.ceil(d.total/PS);document.getElementById('pageInfo').textContent='Page '+(currentPage+1)+' / '+(tp||1)+' ('+d.total+')';document.getElementById('prevBtn').disabled=currentPage===0;document.getElementById('nextBtn').disabled=currentPage>=tp-1}catch(e){toast('Load failed','#e63946')}}

async function createKeys(){const c=parseInt(document.getElementById('keyCount').value)||1;const dur=document.getElementById('keyDuration').value;const lab=document.getElementById('keyLabel').value;const md=parseInt(document.getElementById('keyMaxDev').value)||1;try{const r=await fetch(API+'/api/admin/keys',{method:'POST',headers:headers(),body:JSON.stringify({count:c,duration:dur,label:lab,max_devices:md})});const d=await r.json();if(d.error){toast(d.error,'#e63946');return}document.getElementById('createdKeys').style.display='block';document.getElementById('createdList').innerHTML=d.keys.map(k=>'<div class="key-line" onclick="navigator.clipboard.writeText(\\''+k.key+'\\');toast(\\'Copied!\\')">'+k.key+'</div>').join('');toast(d.created+' key(s) created');loadStats();loadKeys()}catch(e){toast('Failed','#e63946')}}

async function revokeKey(k){if(!confirm('Revoke '+k+'?'))return;await fetch(API+'/api/admin/keys/'+k,{method:'DELETE',headers:headers()});toast('Revoked');loadStats();loadKeys()}
async function resetHwid(k){if(!confirm('Reset HWID for '+k+'?'))return;await fetch(API+'/api/admin/keys/'+k+'/reset-hwid',{method:'POST',headers:headers()});toast('HWID reset');loadKeys()}
function filterKeys(b,s){document.querySelectorAll('.filter-btn').forEach(x=>x.classList.remove('active'));b.classList.add('active');currentFilter=s;currentPage=0;loadKeys()}
function prevPage(){if(currentPage>0){currentPage--;loadKeys()}}
function nextPage(){currentPage++;loadKeys()}

async function loadLogs(){const kf=document.getElementById('logKeyFilter').value;const hf=document.getElementById('logHwidFilter').value;let url=API+'/api/admin/logs?limit='+PS+'&offset='+(logPage*PS);if(kf)url+='&key='+encodeURIComponent(kf);if(hf)url+='&hwid='+encodeURIComponent(hf);try{const r=await fetch(url,{headers:headers()});const d=await r.json();document.getElementById('logsBody').innerHTML=d.logs.length?d.logs.map(l=>'<tr><td>'+timeAgo(l.created_at)+'</td><td class="key-cell" style="font-size:11px">'+l.key.slice(0,19)+'</td><td><span class="badge badge-'+(l.action==='validate_ok'?'active':l.action==='blocked'?'revoked':'info')+'">'+l.action+'</span></td><td class="hwid-cell" title="'+l.hwid+'">'+(l.hwid?l.hwid.slice(0,12)+'...':'\\u2014')+'</td><td class="ip-cell">'+l.ip+'</td><td>'+l.version+'</td><td style="font-size:12px;color:var(--text-dim)">'+l.detail+'</td></tr>').join(''):'<tr><td colspan="7" class="empty">No logs yet</td></tr>';const tp=Math.ceil(d.total/PS);document.getElementById('logPageInfo').textContent='Page '+(logPage+1)+' / '+(tp||1)+' ('+d.total+')'}catch(e){}}
function logPrevPage(){if(logPage>0){logPage--;loadLogs()}}
function logNextPage(){logPage++;loadLogs()}

async function loadUsers(){try{const r=await fetch(API+'/api/admin/users',{headers:headers()});const d=await r.json();document.getElementById('usersBody').innerHTML=d.users.length?d.users.map(u=>'<tr><td class="hwid-cell" style="max-width:160px" title="'+u.hwid+'">'+u.hwid.slice(0,20)+'...</td><td>'+timeAgo(u.last_seen)+'</td><td class="ip-cell">'+u.last_ip+'</td><td>'+u.version+'</td><td>'+u.total_logins+'</td><td style="font-size:11px">'+u.keys_used.map(k=>k.slice(0,19)).join(', ')+'</td><td><button class="btn btn-sm btn-ghost" onclick="document.getElementById(\\'blHwid\\').value=\\''+u.hwid+'\\';switchTab(document.querySelectorAll(\\'.tab\\')[4],\\'blacklist\\')">Ban</button></td></tr>').join(''):'<tr><td colspan="7" class="empty">No users tracked yet</td></tr>'}catch(e){}}

async function loadAnnouncements(){try{const r=await fetch(API+'/api/admin/announcements',{headers:headers()});const d=await r.json();document.getElementById('annList').innerHTML=d.announcements.length?d.announcements.map(a=>'<div class="announcement-card"><span class="badge badge-'+a.type+'" style="margin-right:10px">'+a.type+'</span><span class="msg">'+a.message+'</span><span style="font-size:11px;color:var(--text-dim);margin:0 12px">'+timeAgo(a.created_at)+'</span><button class="btn btn-sm btn-ghost" onclick="deleteAnnouncement('+a.id+')">Delete</button></div>').join(''):'<div class="empty">No announcements</div>'}catch(e){}}
async function createAnnouncement(){const msg=document.getElementById('annMsg').value;const type=document.getElementById('annType').value;if(!msg){toast('Enter a message','#e63946');return}await fetch(API+'/api/admin/announcements',{method:'POST',headers:headers(),body:JSON.stringify({message:msg,type})});document.getElementById('annMsg').value='';toast('Posted');loadAnnouncements()}
async function deleteAnnouncement(id){await fetch(API+'/api/admin/announcements/'+id,{method:'DELETE',headers:headers()});toast('Deleted');loadAnnouncements()}

async function loadBlacklist(){try{const r=await fetch(API+'/api/admin/blacklist',{headers:headers()});const d=await r.json();document.getElementById('blBody').innerHTML=d.blacklist.length?d.blacklist.map(b=>'<tr><td class="hwid-cell" style="max-width:200px" title="'+b.hwid+'">'+b.hwid+'</td><td>'+b.reason+'</td><td>'+timeAgo(b.created_at)+'</td><td><button class="btn btn-sm btn-ghost" onclick="removeBlacklist('+b.id+')">Unblock</button></td></tr>').join(''):'<tr><td colspan="4" class="empty">No blacklisted HWIDs</td></tr>'}catch(e){}}
async function addBlacklist(){const hwid=document.getElementById('blHwid').value;const reason=document.getElementById('blReason').value;if(!hwid){toast('Enter HWID','#e63946');return}await fetch(API+'/api/admin/blacklist',{method:'POST',headers:headers(),body:JSON.stringify({hwid,reason})});document.getElementById('blHwid').value='';document.getElementById('blReason').value='';toast('Blocked');loadBlacklist();loadStats()}
async function removeBlacklist(id){await fetch(API+'/api/admin/blacklist/'+id,{method:'DELETE',headers:headers()});toast('Unblocked');loadBlacklist();loadStats()}
</script>
</body>
</html>`;

app.get('/admin', (req, res) => res.type('html').send(ADMIN_HTML));
app.get('/admin.html', (req, res) => res.type('html').send(ADMIN_HTML));
app.get('/', (req, res) => res.json({ status: 'offset backend online', version: '2.0', admin: '/admin' }));

// ── Start ────────────────────────────────────────────────────
initDB().then(() => {
  autoExpire(); // run once at boot
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[offset] server v2.0 live on :${PORT}`);
  });
}).catch(err => {
  console.error('[offset] failed to start:', err);
  process.exit(1);
});
