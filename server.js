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
      if (!match) return res.status(400).json({ error: 'invalid duration format' });
      const num = parseInt(match[1]);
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
    if (status) { query += ' WHERE status = $1'; params.push(status); }
    query += ` ORDER BY created_at DESC LIMIT $${params.length+1} OFFSET $${params.length+2}`;
    params.push(parseInt(limit), parseInt(offset));
    const result = await pool.query(query, params);
    let countQuery = 'SELECT COUNT(*) FROM keys';
    if (status) countQuery += ` WHERE status = $1`;
    const countResult = await pool.query(countQuery, status ? [status] : []);
    res.json({ total: parseInt(countResult.rows[0].count), keys: result.rows });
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
    res.status(500).json({ error: 'failed to get stats' });
  }
});

// ══════════════════════════════════════════════════════════════
//  CLIENT VALIDATION
// ══════════════════════════════════════════════════════════════

app.post('/api/validate', async (req, res) => {
  try {
    const { key, hwid } = req.body;
    if (!key) return res.json({ valid: false, reason: 'no key provided' });
    const result = await pool.query('SELECT * FROM keys WHERE key = $1', [key]);
    if (result.rows.length === 0) return res.json({ valid: false, reason: 'invalid key' });
    const row = result.rows[0];
    if (row.status === 'revoked') return res.json({ valid: false, reason: 'key revoked' });
    if (row.expires_at && new Date(row.expires_at) < new Date()) {
      await pool.query(`UPDATE keys SET status = 'expired' WHERE id = $1`, [row.id]);
      return res.json({ valid: false, reason: 'key expired' });
    }
    if (row.hwid && hwid && row.hwid !== hwid) {
      return res.json({ valid: false, reason: 'key bound to different hardware' });
    }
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
    res.json({ valid: true, reason: 'valid', expires_at: expiresAt, remaining, lifetime: row.duration === -1, label: row.label });
  } catch (err) {
    console.error('[validate]', err);
    res.json({ valid: false, reason: 'server error' });
  }
});

// ══════════════════════════════════════════════════════════════
//  ADMIN PANEL — EMBEDDED HTML (no separate file needed)
// ══════════════════════════════════════════════════════════════

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Offset — Admin</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0a0a0a;--surface:#111;--surface2:#1a1a1a;--border:#222;--red:#e63946;--red-dim:#8b1a22;--text:#ccc;--text-dim:#666;--green:#2ecc71;--yellow:#f39c12;--font:'Segoe UI',system-ui,-apple-system,sans-serif}
body{background:var(--bg);color:var(--text);font-family:var(--font);min-height:100vh}
.container{max-width:960px;margin:0 auto;padding:24px}
.header{display:flex;align-items:center;justify-content:space-between;padding:16px 0;border-bottom:1px solid var(--border);margin-bottom:24px}
.header h1{font-size:20px;font-weight:600;color:#fff}
.header h1 span{color:var(--red)}
.header .stats{display:flex;gap:16px;font-size:13px}
.stat{padding:4px 10px;border-radius:6px;background:var(--surface2)}
.stat b{color:#fff}
.auth-bar{display:flex;gap:8px;margin-bottom:24px}
.auth-bar input{flex:1;padding:10px 14px;background:var(--surface);border:1px solid var(--border);border-radius:8px;color:#fff;font-size:14px;outline:none}
.auth-bar input:focus{border-color:var(--red)}
.auth-bar button{padding:10px 20px;background:var(--red);border:none;border-radius:8px;color:#fff;font-weight:600;cursor:pointer;font-size:14px;white-space:nowrap}
.auth-bar button:hover{background:#ff4757}
.create-section{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:20px;margin-bottom:24px}
.create-section h2{font-size:15px;font-weight:600;color:#fff;margin-bottom:16px}
.create-row{display:flex;gap:8px;flex-wrap:wrap;align-items:end}
.field{display:flex;flex-direction:column;gap:4px}
.field label{font-size:11px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px}
.field select,.field input{padding:8px 12px;background:var(--surface2);border:1px solid var(--border);border-radius:6px;color:#fff;font-size:13px;outline:none}
.field select:focus,.field input:focus{border-color:var(--red)}
.btn{padding:8px 18px;background:var(--red);border:none;border-radius:6px;color:#fff;font-weight:600;cursor:pointer;font-size:13px;transition:background .15s}
.btn:hover{background:#ff4757}
.btn-sm{padding:5px 12px;font-size:12px;border-radius:5px}
.btn-ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
.btn-ghost:hover{border-color:var(--red);color:var(--red);background:transparent}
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
.key-cell{font-family:'Consolas','Courier New',monospace;color:#fff;cursor:pointer}
.key-cell:hover{color:var(--red)}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.badge-active{background:#2ecc7122;color:var(--green)}
.badge-expired{background:#f39c1222;color:var(--yellow)}
.badge-revoked{background:#e6394622;color:var(--red)}
.hwid-cell{font-family:monospace;font-size:11px;color:var(--text-dim);max-width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.actions{display:flex;gap:4px}
.pagination{display:flex;justify-content:space-between;align-items:center;padding:12px 14px;background:var(--surface2)}
.pagination span{font-size:12px;color:var(--text-dim)}
.toast{position:fixed;bottom:20px;right:20px;padding:10px 18px;background:var(--green);color:#000;border-radius:8px;font-size:13px;font-weight:600;opacity:0;transition:opacity .3s;pointer-events:none;z-index:999}
.toast.show{opacity:1}
.filters{display:flex;gap:6px;margin-bottom:16px}
.filter-btn{padding:6px 14px;border-radius:6px;border:1px solid var(--border);background:transparent;color:var(--text-dim);font-size:12px;cursor:pointer;transition:all .15s}
.filter-btn.active,.filter-btn:hover{border-color:var(--red);color:var(--red)}
@media(max-width:640px){.create-row{flex-direction:column}.field{width:100%}.header{flex-direction:column;gap:8px;align-items:flex-start}}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1><span>Offset</span> — Admin Panel</h1>
    <div class="stats" id="statsBar"></div>
  </div>
  <div class="auth-bar">
    <input type="password" id="secretInput" placeholder="Admin Secret" />
    <button onclick="authenticate()">Connect</button>
  </div>
  <div id="mainContent" style="display:none">
    <div class="create-section">
      <h2>Create Keys</h2>
      <div class="create-row">
        <div class="field"><label>Amount</label><input type="number" id="keyCount" value="1" min="1" max="100" style="width:70px"></div>
        <div class="field"><label>Duration</label><select id="keyDuration"><option value="1h">1 Hour</option><option value="12h">12 Hours</option><option value="1d">1 Day</option><option value="3d">3 Days</option><option value="7d" selected>7 Days</option><option value="30d">30 Days</option><option value="90d">90 Days</option><option value="365d">365 Days</option><option value="lifetime">Lifetime</option></select></div>
        <div class="field"><label>Label (optional)</label><input type="text" id="keyLabel" placeholder="e.g. for homie" style="width:160px"></div>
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
      <table><thead><tr><th>Key</th><th>Status</th><th>Duration</th><th>Expires</th><th>HWID</th><th>Uses</th><th>Actions</th></tr></thead><tbody id="keysBody"></tbody></table>
      <div class="pagination"><span id="pageInfo"></span><div style="display:flex;gap:6px"><button class="btn btn-sm btn-ghost" id="prevBtn" onclick="prevPage()">Prev</button><button class="btn btn-sm btn-ghost" id="nextBtn" onclick="nextPage()">Next</button></div></div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
let SECRET='';let currentFilter='';let currentPage=0;const PAGE_SIZE=20;const API=window.location.origin;
function toast(msg,color){const t=document.getElementById('toast');t.textContent=msg;t.style.background=color||'#2ecc71';t.classList.add('show');setTimeout(()=>t.classList.remove('show'),2000)}
function headers(){return{'Content-Type':'application/json','Authorization':'Bearer '+SECRET}}
async function authenticate(){SECRET=document.getElementById('secretInput').value;try{const r=await fetch(API+'/api/admin/stats',{headers:headers()});if(r.status===401){toast('Wrong secret','#e63946');return}document.getElementById('mainContent').style.display='block';document.getElementById('secretInput').value='\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022';loadStats();loadKeys();toast('Connected')}catch(e){toast('Connection failed','#e63946')}}
async function loadStats(){try{const r=await fetch(API+'/api/admin/stats',{headers:headers()});const s=await r.json();document.getElementById('statsBar').innerHTML='<div class="stat">Total: <b>'+s.total+'</b></div><div class="stat" style="color:var(--green)">Active: <b>'+s.active+'</b></div><div class="stat" style="color:var(--yellow)">Expired: <b>'+s.expired+'</b></div><div class="stat" style="color:var(--red)">Revoked: <b>'+s.revoked+'</b></div><div class="stat">Bound: <b>'+s.bound+'</b></div>'}catch(e){}}
function formatDuration(s){if(s===-1)return'Lifetime';if(s<3600)return Math.floor(s/60)+'m';if(s<86400)return Math.floor(s/3600)+'h';return Math.floor(s/86400)+'d'}
function formatDate(d){if(!d)return'\\u2014';const dt=new Date(d);const now=new Date();if(dt<now)return'Expired';const diff=Math.floor((dt-now)/1000);if(diff<3600)return Math.floor(diff/60)+'m left';if(diff<86400)return Math.floor(diff/3600)+'h left';return Math.floor(diff/86400)+'d left'}
async function loadKeys(){try{let url=API+'/api/admin/keys?limit='+PAGE_SIZE+'&offset='+(currentPage*PAGE_SIZE);if(currentFilter)url+='&status='+currentFilter;const r=await fetch(url,{headers:headers()});const data=await r.json();const tbody=document.getElementById('keysBody');tbody.innerHTML=data.keys.map(k=>'<tr><td class="key-cell" onclick="navigator.clipboard.writeText(\\''+k.key+'\\');toast(\\'Copied!\\')">'+k.key+'</td><td><span class="badge badge-'+k.status+'">'+k.status+'</span></td><td>'+formatDuration(k.duration)+'</td><td>'+(k.duration===-1?'\\u221e':formatDate(k.expires_at))+'</td><td class="hwid-cell" title="'+(k.hwid||'')+'">'+(k.hwid?k.hwid.slice(0,12)+'\\u2026':'\\u2014')+'</td><td>'+k.uses+'</td><td class="actions">'+(k.status==='active'?'<button class="btn btn-sm btn-ghost" onclick="revokeKey(\\''+k.key+'\\')">Revoke</button>':'')+(k.hwid?'<button class="btn btn-sm btn-ghost" onclick="resetHwid(\\''+k.key+'\\')">Reset HWID</button>':'')+'</td></tr>').join('');const totalPages=Math.ceil(data.total/PAGE_SIZE);document.getElementById('pageInfo').textContent='Page '+(currentPage+1)+' of '+(totalPages||1)+' ('+data.total+' keys)';document.getElementById('prevBtn').disabled=currentPage===0;document.getElementById('nextBtn').disabled=currentPage>=totalPages-1}catch(e){toast('Failed to load keys','#e63946')}}
async function createKeys(){const count=parseInt(document.getElementById('keyCount').value)||1;const duration=document.getElementById('keyDuration').value;const label=document.getElementById('keyLabel').value;try{const r=await fetch(API+'/api/admin/keys',{method:'POST',headers:headers(),body:JSON.stringify({count,duration,label})});const data=await r.json();if(data.error){toast(data.error,'#e63946');return}const box=document.getElementById('createdKeys');const list=document.getElementById('createdList');box.style.display='block';list.innerHTML=data.keys.map(k=>'<div class="key-line" onclick="navigator.clipboard.writeText(\\''+k.key+'\\');toast(\\'Copied!\\')">'+k.key+'</div>').join('');toast(data.created+' key(s) created');loadStats();loadKeys()}catch(e){toast('Failed to create keys','#e63946')}}
async function revokeKey(key){if(!confirm('Revoke '+key+'?'))return;try{await fetch(API+'/api/admin/keys/'+key,{method:'DELETE',headers:headers()});toast('Key revoked');loadStats();loadKeys()}catch(e){toast('Failed','#e63946')}}
async function resetHwid(key){if(!confirm('Reset HWID binding for '+key+'?'))return;try{await fetch(API+'/api/admin/keys/'+key+'/reset-hwid',{method:'POST',headers:headers()});toast('HWID reset');loadKeys()}catch(e){toast('Failed','#e63946')}}
function filterKeys(btn,status){document.querySelectorAll('.filter-btn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');currentFilter=status;currentPage=0;loadKeys()}
function prevPage(){if(currentPage>0){currentPage--;loadKeys()}}
function nextPage(){currentPage++;loadKeys()}
</script>
</body>
</html>`;

// Serve admin panel — both /admin and /admin.html work
app.get('/admin', (req, res) => {
  res.type('html').send(ADMIN_HTML);
});
app.get('/admin.html', (req, res) => {
  res.type('html').send(ADMIN_HTML);
});

// Root shows a simple status
app.get('/', (req, res) => {
  res.json({ status: 'offset backend online', admin: '/admin' });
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
