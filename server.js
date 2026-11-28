const http = require('http');
const net = require('net');
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const Database = require('better-sqlite3');

// ==========================================
// 1. Configuration
// ==========================================
const PORT = parseInt(process.env.PORT || '3000', 10);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin1234';
const WS_PATH = process.env.WS_PATH || '/ws';
const PANEL_PATH = process.env.PANEL_PATH || '/panel';
const PUBLIC_DOMAIN = (process.env.PUBLIC_DOMAIN || '').trim();
const DB_PATH = process.env.DB_PATH || '/data/ipanel.db';

// ==========================================
// 2. Database Setup (SQLite)
// ==========================================
let resolvedDbPath = DB_PATH;
try {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
} catch {
  resolvedDbPath = path.join(__dirname, 'ipanel.db');
}

const db = new Database(resolvedDbPath);
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    uuid TEXT UNIQUE NOT NULL,
    trojan_pass TEXT UNIQUE NOT NULL,
    trojan_hash TEXT UNIQUE NOT NULL,
    sub_token TEXT UNIQUE NOT NULL,
    limit_bytes INTEGER DEFAULT 0,
    used_bytes INTEGER DEFAULT 0,
    expire_days INTEGER DEFAULT 0,
    expire_at INTEGER DEFAULT 0,
    start_on_first_connect INTEGER DEFAULT 0,
    ip_limit INTEGER DEFAULT 0,
    enabled INTEGER DEFAULT 1,
    note TEXT DEFAULT '',
    last_connected_at INTEGER DEFAULT 0,
    created_at INTEGER DEFAULT (strftime('%s', 'now'))
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

const DEFAULT_SETTINGS = {
  panel_title: 'iPanel',
  clean_ip: '',
  custom_sni: '',
  fingerprint: 'chrome',
  fragment_enabled: '0',
  fragment_length: '10-20',
  fragment_interval: '10-20',
  enable_vless: '1',
  enable_trojan: '1'
};

const stmtInsertSetting = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
for (const [k, v] of Object.entries(DEFAULT_SETTINGS)) {
  stmtInsertSetting.run(k, v);
}

function getAllSettings() {
  const rows = db.prepare('SELECT key, value FROM settings').all();
  const obj = { ...DEFAULT_SETTINGS };
  for (const r of rows) obj[r.key] = r.value;
  return obj;
}

// Prepared Statements
const stmtUserByUuid = db.prepare('SELECT * FROM users WHERE uuid = ?');
const stmtUserByTrojanHash = db.prepare('SELECT * FROM users WHERE trojan_hash = ?');
const stmtUserBySub = db.prepare('SELECT * FROM users WHERE sub_token = ?');
const stmtAddTraffic = db.prepare('UPDATE users SET used_bytes = used_bytes + ?, last_connected_at = ? WHERE id = ?');
const stmtActivateFirstConnect = db.prepare('UPDATE users SET expire_at = ?, start_on_first_connect = 0 WHERE id = ?');

// ==========================================
// 3. Runtime Telemetry & Connection Tracking
// ==========================================
const activeUserIps = new Map(); // userId -> Map<ip, count>
let totalActiveConnections = 0;
let sessionTrafficBytes = 0;
const serverStartTime = Date.now();

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function trackConnectionOpen(userId, ip) {
  totalActiveConnections++;
  if (!activeUserIps.has(userId)) activeUserIps.set(userId, new Map());
  const ipMap = activeUserIps.get(userId);
  ipMap.set(ip, (ipMap.get(ip) || 0) + 1);
}

function trackConnectionClose(userId, ip) {
  totalActiveConnections = Math.max(0, totalActiveConnections - 1);
  const ipMap = activeUserIps.get(userId);
  if (!ipMap) return;
  const next = (ipMap.get(ip) || 1) - 1;
  if (next <= 0) ipMap.delete(ip);
  else ipMap.set(ip, next);
  if (ipMap.size === 0) activeUserIps.delete(userId);
}

function getOnlineUserCount() {
  return activeUserIps.size;
}

function getUserOnlineIpCount(userId) {
  const ipMap = activeUserIps.get(userId);
  return ipMap ? ipMap.size : 0;
}

// ==========================================
// 4. Helpers & Protocol Parsers
// ==========================================
const SESSION_TOKEN = crypto.createHash('sha256').update(ADMIN_PASSWORD + '_ipanel_ios_v2').digest('hex');

function sha224Hex(str) {
  return crypto.createHash('sha224').update(str).digest('hex');
}

function isAuthorized(req) {
  const auth = req.headers['authorization'] || '';
  return auth === `Bearer ${SESSION_TOKEN}`;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (data.length > 5e6) req.destroy();
    });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch (e) {
        reject(e);
      }
    });
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function formatUUID(buf) {
  const hex = buf.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

// Parse Trojan Header
function tryParseTrojanHeader(buffer) {
  if (buffer.length < 62) return null;
  if (buffer[56] !== 0x0d || buffer[57] !== 0x0a) return null;

  const hashHex = buffer.subarray(0, 56).toString('ascii');
  if (!/^[a-f0-9]{56}$/.test(hashHex)) return null;

  const cmd = buffer[58];
  if (cmd !== 1) return { error: 'Trojan: Only TCP (CMD 1) is supported' };

  const atyp = buffer[59];
  let idx = 60;
  let host = '';

  if (atyp === 1) {
    if (buffer.length < idx + 4 + 2 + 2) return { error: 'Trojan: Truncated IPv4' };
    host = Array.from(buffer.subarray(idx, idx + 4)).join('.');
    idx += 4;
  } else if (atyp === 3) {
    const len = buffer[idx];
    idx += 1;
    if (buffer.length < idx + len + 2 + 2) return { error: 'Trojan: Truncated Domain' };
    host = buffer.subarray(idx, idx + len).toString('utf8');
    idx += len;
  } else if (atyp === 4) {
    if (buffer.length < idx + 16 + 2 + 2) return { error: 'Trojan: Truncated IPv6' };
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buffer.readUInt16BE(idx + i).toString(16));
    host = parts.join(':');
    idx += 16;
  } else {
    return { error: `Trojan: Unknown ATYP ${atyp}` };
  }

  const port = buffer.readUInt16BE(idx);
  idx += 2;

  if (buffer[idx] !== 0x0d || buffer[idx + 1] !== 0x0a) {
    return { error: 'Trojan: Missing trailing CRLF' };
  }
  idx += 2;

  return {
    protocol: 'trojan',
    trojanHash: hashHex,
    host,
    port,
    rawClientData: buffer.subarray(idx)
  };
}

// Parse VLESS Header
function parseVlessHeader(buffer) {
  if (buffer.length < 24) return { error: 'VLESS: Header too short' };

  const version = buffer[0];
  const uuid = formatUUID(buffer.subarray(1, 17));
  const optLength = buffer[17];
  const cmdIndex = 18 + optLength;
  if (buffer.length < cmdIndex + 4) return { error: 'VLESS: Truncated header' };

  const command = buffer[cmdIndex];
  if (command !== 1) return { error: 'VLESS: Only TCP (command 1) is supported' };

  const port = buffer.readUInt16BE(cmdIndex + 1);
  const addrType = buffer[cmdIndex + 3];
  let addrIndex = cmdIndex + 4;
  let host = '';

  if (addrType === 1) {
    if (buffer.length < addrIndex + 4) return { error: 'VLESS: Truncated IPv4' };
    host = Array.from(buffer.subarray(addrIndex, addrIndex + 4)).join('.');
    addrIndex += 4;
  } else if (addrType === 2) {
    const domainLen = buffer[addrIndex];
    addrIndex += 1;
    if (buffer.length < addrIndex + domainLen) return { error: 'VLESS: Truncated Domain' };
    host = buffer.subarray(addrIndex, addrIndex + domainLen).toString('utf8');
    addrIndex += domainLen;
  } else if (addrType === 3) {
    if (buffer.length < addrIndex + 16) return { error: 'VLESS: Truncated IPv6' };
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buffer.readUInt16BE(addrIndex + i).toString(16));
    host = parts.join(':');
    addrIndex += 16;
  } else {
    return { error: `VLESS: Unknown address type ${addrType}` };
  }

  return {
    protocol: 'vless',
    version,
    uuid,
    host,
    port,
    rawClientData: buffer.subarray(addrIndex)
  };
}

function validateAndActivateUser(user, clientIp) {
  if (!user || !user.enabled) return { ok: false, reason: 'Disabled or not found' };
  const now = Math.floor(Date.now() / 1000);

  // Start on first connect activation
  if (user.start_on_first_connect && user.expire_days > 0 && user.expire_at === 0) {
    const newExpire = now + user.expire_days * 86400;
    stmtActivateFirstConnect.run(newExpire, user.id);
    user.expire_at = newExpire;
    user.start_on_first_connect = 0;
  }

  if (user.expire_at > 0 && now > user.expire_at) return { ok: false, reason: 'Expired' };
  if (user.limit_bytes > 0 && user.used_bytes >= user.limit_bytes) return { ok: false, reason: 'Quota exceeded' };

  if (user.ip_limit > 0) {
    const ipMap = activeUserIps.get(user.id);
    if (ipMap && !ipMap.has(clientIp) && ipMap.size >= user.ip_limit) {
      return { ok: false, reason: 'IP limit reached' };
    }
  }

  return { ok: true, user };
}

// ==========================================
// 5. Config & Subscription Builders
// ==========================================
function buildUserLinks(user, reqHost, settings) {
  const domain = PUBLIC_DOMAIN || reqHost;
  const connectAddr = (settings.clean_ip || '').trim() || domain;
  const sni = (settings.custom_sni || '').trim() || domain;
  const fp = settings.fingerprint || 'chrome';
  const encodedPath = encodeURIComponent(WS_PATH);
  const fragParam = settings.fragment_enabled === '1'
    ? `&fragment=${encodeURIComponent(`${settings.fragment_length},${settings.fragment_interval},tlshello`)}`
    : '';

  const links = [];
  let vlessLink = '';
  let trojanLink = '';

  if (settings.enable_vless === '1') {
    vlessLink = `vless://${user.uuid}@${connectAddr}:443?encryption=none&security=tls&sni=${sni}&fp=${fp}&type=ws&host=${domain}&path=${encodedPath}${fragParam}#${encodeURIComponent(user.name + ' [VLESS]')}`;
    links.push(vlessLink);
  }
  if (settings.enable_trojan === '1') {
    trojanLink = `trojan://${user.trojan_pass}@${connectAddr}:443?security=tls&sni=${sni}&fp=${fp}&type=ws&host=${domain}&path=${encodedPath}${fragParam}#${encodeURIComponent(user.name + ' [Trojan]')}`;
    links.push(trojanLink);
  }

  return { vlessLink, trojanLink, links, domain, connectAddr, sni, fp };
}

function buildClashYaml(user, reqHost, settings) {
  const { domain, connectAddr, sni, fp } = buildUserLinks(user, reqHost, settings);
  const proxies = [];
  const proxyNames = [];

  if (settings.enable_vless === '1') {
    const pName = `${user.name} VLESS`;
    proxyNames.push(pName);
    proxies.push(`  - name: "${pName}"
    type: vless
    server: ${connectAddr}
    port: 443
    uuid: ${user.uuid}
    tls: true
    udp: false
    servername: ${sni}
    client-fingerprint: ${fp}
    network: ws
    ws-opts:
      path: "${WS_PATH}"
      headers:
        Host: ${domain}`);
  }

  if (settings.enable_trojan === '1') {
    const pName = `${user.name} Trojan`;
    proxyNames.push(pName);
    proxies.push(`  - name: "${pName}"
    type: trojan
    server: ${connectAddr}
    port: 443
    password: "${user.trojan_pass}"
    udp: false
    sni: ${sni}
    client-fingerprint: ${fp}
    network: ws
    ws-opts:
      path: "${WS_PATH}"
      headers:
        Host: ${domain}`);
  }

  const namesList = proxyNames.map(n => `      - "${n}"`).join('\n');

  return `port: 7890
socks-port: 7891
allow-lan: false
mode: rule
log-level: info
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

proxies:
${proxies.join('\n')}

proxy-groups:
  - name: "🚀 Proxy"
    type: select
    proxies:
${namesList}
      - DIRECT

rules:
  - GEOIP,IR,DIRECT
  - MATCH,🚀 Proxy
`;
}

// ==========================================
// 6. Static File Cache
// ==========================================
const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const STATUS_HTML = fs.readFileSync(path.join(__dirname, 'public', 'status.html'), 'utf8');

// ==========================================
// 7. HTTP Server
// ==========================================
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const reqHost = req.headers.host || 'localhost';

  // Healthcheck for Railway
  if (url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('OK');
  }

  // Ping endpoint for Tools tab
  if (url.pathname === '/api/ping') {
    return sendJson(res, 200, { pong: Date.now() });
  }

  // User Subscription Endpoint: /sub/<sub_token>
  if (url.pathname.startsWith('/sub/')) {
    const token = url.pathname.slice(5).trim();
    const user = stmtUserBySub.get(token);
    if (!user) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Subscription not found');
    }

    const settings = getAllSettings();
    const format = url.searchParams.get('format') || '';
    const userInfoHeader = `upload=0; download=${user.used_bytes}; total=${user.limit_bytes}; expire=${user.expire_at}`;
    const titleB64 = Buffer.from(settings.panel_title || 'iPanel').toString('base64');

    if (format === 'clash' || format === 'yaml') {
      const yaml = buildClashYaml(user, reqHost, settings);
      res.writeHead(200, {
        'Content-Type': 'text/yaml; charset=utf-8',
        'Content-Disposition': `attachment; filename="${encodeURIComponent(user.name)}.yaml"`,
        'Subscription-Userinfo': userInfoHeader,
        'Profile-Title': `base64:${titleB64}`,
        'Profile-Update-Interval': '12'
      });
      return res.end(yaml);
    }

    const { links } = buildUserLinks(user, reqHost, settings);
    const base64Sub = Buffer.from(links.join('\n'), 'utf8').toString('base64');
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Subscription-Userinfo': userInfoHeader,
      'Profile-Title': `base64:${titleB64}`,
      'Profile-Update-Interval': '12'
    });
    return res.end(base64Sub);
  }

  // User Status Page API: /api/status/<sub_token>
  if (url.pathname.startsWith('/api/status/')) {
    const token = url.pathname.slice(12).trim();
    const user = stmtUserBySub.get(token);
    if (!user) return sendJson(res, 404, { error: 'User not found' });
    const settings = getAllSettings();
    const built = buildUserLinks(user, reqHost, settings);
    return sendJson(res, 200, {
      panelTitle: settings.panel_title,
      name: user.name,
      enabled: Boolean(user.enabled),
      usedBytes: user.used_bytes,
      limitBytes: user.limit_bytes,
      expireAt: user.expire_at,
      expireDays: user.expire_days,
      startOnFirstConnect: Boolean(user.start_on_first_connect),
      ipLimit: user.ip_limit,
      onlineIps: getUserOnlineIpCount(user.id),
      vlessLink: built.vlessLink,
      trojanLink: built.trojanLink,
      subUrl: `https://${built.domain}/sub/${user.sub_token}`,
      clashUrl: `https://${built.domain}/sub/${user.sub_token}?format=clash`
    });
  }

  // User Status Page UI: /status/<sub_token>
  if (url.pathname.startsWith('/status/')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(STATUS_HTML);
  }

  // Admin Login
  if (url.pathname === '/api/login' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      if (body.password === ADMIN_PASSWORD) {
        return sendJson(res, 200, { token: SESSION_TOKEN });
      }
      return sendJson(res, 401, { error: 'رمز عبور نادرست است' });
    } catch {
      return sendJson(res, 400, { error: 'Bad Request' });
    }
  }

  // Protected Admin APIs
  if (url.pathname.startsWith('/api/')) {
    if (!isAuthorized(req)) return sendJson(res, 401, { error: 'Unauthorized' });

    // Dashboard Overview Stats
    if (url.pathname === '/api/stats' && req.method === 'GET') {
      const totals = db.prepare(`
        SELECT
          COUNT(*) as totalUsers,
          SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) as activeUsers,
          COALESCE(SUM(used_bytes), 0) as totalTraffic
        FROM users
      `).get();

      const mem = process.memoryUsage();
      return sendJson(res, 200, {
        totalUsers: totals.totalUsers || 0,
        activeUsers: totals.activeUsers || 0,
        onlineUsers: getOnlineUserCount(),
        activeConnections: totalActiveConnections,
        totalTrafficBytes: totals.totalTraffic || 0,
        sessionTrafficBytes,
        uptimeSec: Math.floor((Date.now() - serverStartTime) / 1000),
        ramUsedMb: Math.round(mem.rss / 1024 / 1024),
        ramTotalMb: Math.round(os.totalmem() / 1024 / 1024),
        nodeVersion: process.version,
        wsPath: WS_PATH,
        domain: PUBLIC_DOMAIN || reqHost
      });
    }

    // List Users
    if (url.pathname === '/api/users' && req.method === 'GET') {
      const settings = getAllSettings();
      const users = db.prepare('SELECT * FROM users ORDER BY id DESC').all().map(u => {
        const built = buildUserLinks(u, reqHost, settings);
        return {
          ...u,
          onlineIps: getUserOnlineIpCount(u.id),
          vlessLink: built.vlessLink,
          trojanLink: built.trojanLink,
          subUrl: `https://${built.domain}/sub/${u.sub_token}`,
          clashUrl: `https://${built.domain}/sub/${u.sub_token}?format=clash`,
          statusUrl: `https://${built.domain}/status/${u.sub_token}`
        };
      });
      return sendJson(res, 200, { users });
    }

    // Create User
    if (url.pathname === '/api/users' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const name = String(body.name || 'User').trim().slice(0, 48);
      const uuid = crypto.randomUUID();
      const trojanPass = crypto.randomBytes(12).toString('hex');
      const trojanHash = sha224Hex(trojanPass);
      const subToken = crypto.randomBytes(10).toString('hex');
      const limitBytes = Math.round(Math.max(0, Number(body.limitGb || 0)) * 1024 * 1024 * 1024);
      const expireDays = Math.max(0, Math.floor(Number(body.days || 0)));
      const startOnFirst = body.startOnFirstConnect ? 1 : 0;
      const expireAt = (!startOnFirst && expireDays > 0) ? Math.floor(Date.now() / 1000) + expireDays * 86400 : 0;
      const ipLimit = Math.max(0, Math.floor(Number(body.ipLimit || 0)));
      const note = String(body.note || '').trim().slice(0, 200);

      db.prepare(`
        INSERT INTO users (name, uuid, trojan_pass, trojan_hash, sub_token, limit_bytes, expire_days, expire_at, start_on_first_connect, ip_limit, note)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(name, uuid, trojanPass, trojanHash, subToken, limitBytes, expireDays, expireAt, startOnFirst, ipLimit, note);

      return sendJson(res, 201, { ok: true, uuid });
    }

    // Update User
    const userIdMatch = url.pathname.match(/^\/api\/users\/(\d+)$/);
    if (userIdMatch && req.method === 'PUT') {
      const id = Number(userIdMatch[1]);
      const body = await readJsonBody(req);
      const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
      if (!existing) return sendJson(res, 404, { error: 'Not found' });

      const name = String(body.name || existing.name).trim().slice(0, 48);
      const limitBytes = body.limitGb !== undefined
        ? Math.round(Math.max(0, Number(body.limitGb || 0)) * 1024 * 1024 * 1024)
        : existing.limit_bytes;
      const ipLimit = body.ipLimit !== undefined
        ? Math.max(0, Math.floor(Number(body.ipLimit || 0)))
        : existing.ip_limit;
      const note = body.note !== undefined ? String(body.note).trim().slice(0, 200) : existing.note;

      let expireAt = existing.expire_at;
      let expireDays = existing.expire_days;
      let startOnFirst = existing.start_on_first_connect;

      if (body.addDays !== undefined && Number(body.addDays) !== 0) {
        const delta = Math.floor(Number(body.addDays)) * 86400;
        const base = expireAt > Math.floor(Date.now() / 1000) ? expireAt : Math.floor(Date.now() / 1000);
        expireAt = Math.max(0, base + delta);
        startOnFirst = 0;
      } else if (body.days !== undefined) {
        expireDays = Math.max(0, Math.floor(Number(body.days || 0)));
        startOnFirst = body.startOnFirstConnect ? 1 : 0;
        expireAt = (!startOnFirst && expireDays > 0) ? Math.floor(Date.now() / 1000) + expireDays * 86400 : 0;
      }

      db.prepare(`
        UPDATE users SET name = ?, limit_bytes = ?, expire_days = ?, expire_at = ?, start_on_first_connect = ?, ip_limit = ?, note = ?
        WHERE id = ?
      `).run(name, limitBytes, expireDays, expireAt, startOnFirst, ipLimit, note, id);

      return sendJson(res, 200, { ok: true });
    }

    // Delete User
    if (userIdMatch && req.method === 'DELETE') {
      db.prepare('DELETE FROM users WHERE id = ?').run(Number(userIdMatch[1]));
      return sendJson(res, 200, { ok: true });
    }

    // Toggle User
    const toggleMatch = url.pathname.match(/^\/api\/users\/(\d+)\/toggle$/);
    if (toggleMatch && req.method === 'POST') {
      db.prepare('UPDATE users SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = ?')
        .run(Number(toggleMatch[1]));
      return sendJson(res, 200, { ok: true });
    }

    // Reset Traffic
    const resetMatch = url.pathname.match(/^\/api\/users\/(\d+)\/reset$/);
    if (resetMatch && req.method === 'POST') {
      db.prepare('UPDATE users SET used_bytes = 0 WHERE id = ?').run(Number(resetMatch[1]));
      return sendJson(res, 200, { ok: true });
    }

    // Get Settings
    if (url.pathname === '/api/settings' && req.method === 'GET') {
      return sendJson(res, 200, getAllSettings());
    }

    // Save Settings
    if (url.pathname === '/api/settings' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const stmt = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
      const tx = db.transaction(entries => {
        for (const [k, v] of entries) {
          if (k in DEFAULT_SETTINGS) stmt.run(k, String(v ?? ''));
        }
      });
      tx(Object.entries(body));
      return sendJson(res, 200, { ok: true, settings: getAllSettings() });
    }

    // Backup Database
    if (url.pathname === '/api/backup' && req.method === 'GET') {
      const users = db.prepare('SELECT * FROM users').all();
      const settings = getAllSettings();
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="ipanel-backup-${Date.now()}.json"`
      });
      return res.end(JSON.stringify({ version: 2, exportedAt: new Date().toISOString(), settings, users }, null, 2));
    }

    // Restore Database
    if (url.pathname === '/api/restore' && req.method === 'POST') {
      try {
        const body = await readJsonBody(req);
        if (!Array.isArray(body.users)) return sendJson(res, 400, { error: 'Invalid backup format' });

        const insertUser = db.prepare(`
          INSERT OR REPLACE INTO users (id, name, uuid, trojan_pass, trojan_hash, sub_token, limit_bytes, used_bytes, expire_days, expire_at, start_on_first_connect, ip_limit, enabled, note, last_connected_at, created_at)
          VALUES (@id, @name, @uuid, @trojan_pass, @trojan_hash, @sub_token, @limit_bytes, @used_bytes, @expire_days, @expire_at, @start_on_first_connect, @ip_limit, @enabled, @note, @last_connected_at, @created_at)
        `);
        const upsertSetting = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');

        const tx = db.transaction(() => {
          for (const u of body.users) insertUser.run(u);
          if (body.settings && typeof body.settings === 'object') {
            for (const [k, v] of Object.entries(body.settings)) {
              if (k in DEFAULT_SETTINGS) upsertSetting.run(k, String(v ?? ''));
            }
          }
        });
        tx();
        return sendJson(res, 200, { ok: true, restoredUsers: body.users.length });
      } catch (e) {
        return sendJson(res, 400, { error: 'Restore failed: ' + e.message });
      }
    }

    return sendJson(res, 404, { error: 'API route not found' });
  }

  // Admin Panel UI
  if (url.pathname === PANEL_PATH || url.pathname === PANEL_PATH + '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(INDEX_HTML);
  }

  // Camouflage Root Page
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<!doctype html><html><head><title>Welcome</title></head><body style="font-family:sans-serif;text-align:center;padding-top:15vh;color:#666"><h1>200 OK</h1><p>Edge node is operational.</p></body></html>');
});

// ==========================================
// 8. WebSocket Tunnel Engine (VLESS + Trojan)
// ==========================================
const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname !== WS_PATH) {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, ws => {
    wss.emit('connection', ws, req);
  });
});

wss.on('connection', (ws, req) => {
  const clientIp = getClientIp(req);
  let remoteSocket = null;
  let activeUserId = null;
  let bytesCounter = 0;
  let cleanedUp = false;

  const flushTraffic = () => {
    if (activeUserId && bytesCounter > 0) {
      stmtAddTraffic.run(bytesCounter, Math.floor(Date.now() / 1000), activeUserId);
      sessionTrafficBytes += bytesCounter;
      bytesCounter = 0;
    }
  };

  const trafficTimer = setInterval(flushTraffic, 4000);

  const cleanup = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    clearInterval(trafficTimer);
    flushTraffic();
    if (activeUserId) trackConnectionClose(activeUserId, clientIp);
    if (remoteSocket && !remoteSocket.destroyed) remoteSocket.destroy();
  };

  ws.on('message', msg => {
    const chunk = Buffer.isBuffer(msg) ? msg : Buffer.from(msg);

    if (remoteSocket) {
      bytesCounter += chunk.length;
      if (!remoteSocket.destroyed) remoteSocket.write(chunk);
      return;
    }

    // Attempt Trojan first, then VLESS
    let parsed = tryParseTrojanHeader(chunk);
    let user = null;

    if (parsed && !parsed.error) {
      user = stmtUserByTrojanHash.get(parsed.trojanHash);
    } else if (!parsed) {
      parsed = parseVlessHeader(chunk);
      if (!parsed.error) {
        user = stmtUserByUuid.get(parsed.uuid);
      }
    }

    if (!parsed || parsed.error) {
      ws.close(1002, parsed ? parsed.error : 'Invalid protocol');
      return;
    }

    const check = validateAndActivateUser(user, clientIp);
    if (!check.ok) {
      ws.close(1008, check.reason);
      return;
    }

    activeUserId = user.id;
    trackConnectionOpen(activeUserId, clientIp);

    let vlessResponseSent = parsed.protocol !== 'vless';

    remoteSocket = net.createConnection({ host: parsed.host, port: parsed.port }, () => {
      if (parsed.rawClientData && parsed.rawClientData.length > 0) {
        bytesCounter += parsed.rawClientData.length;
        remoteSocket.write(parsed.rawClientData);
      }
    });

    remoteSocket.on('data', data => {
      if (ws.readyState !== ws.OPEN) return;
      bytesCounter += data.length;
      if (!vlessResponseSent) {
        vlessResponseSent = true;
        ws.send(Buffer.concat([Buffer.from([parsed.version, 0]), data]));
      } else {
        ws.send(data);
      }
    });

    remoteSocket.on('error', () => ws.close());
    remoteSocket.on('close', () => ws.close());
  });

  ws.on('close', cleanup);
  ws.on('error', cleanup);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[iPanel] Listening on 0.0.0.0:${PORT} | Panel: ${PANEL_PATH} | WS: ${WS_PATH}`);
});
