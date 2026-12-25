import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import pg from 'pg';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const { Pool } = pg;
const PORT = process.env.PORT || 3000;
const ROOT = process.cwd();
const OAUTH_URL = 'https://ngw.devices.sberbank.ru:9443/api/v2/oauth';
const BASES = ['https://api.giga.chat/v1', 'https://gigachat.devices.sberbank.ru/api/v1'];

let tokenCache = { token: '', exp: 0 };
let db = null;

/* ================= DB (Neon) ================= */
async function initDb() {
  const url = (process.env.DATABASE_URL || '').trim();
  if (!url) {
    console.error('❌ DATABASE_URL не задан');
    return null;
  }
  try {
    const pool = new Pool({
      connectionString: url,
      ssl: { rejectUnauthorized: false },
      max: 5
    });
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        email TEXT PRIMARY KEY,
        pass_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS sessions (
        sid TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL
      )
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS budget_state (
        user_id TEXT PRIMARY KEY,
        state JSONB NOT NULL,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    console.log('✅ Neon PostgreSQL подключена');
    return pool;
  } catch (e) {
    console.error('❌ Ошибка подключения к Neon:', e.message);
    return null;
  }
}
const dbReady = initDb();

/* ================= AUTH HELPERS ================= */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(':');
  if (!salt || !hash) return false;
  const check = crypto.scryptSync(password, salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(check, 'hex'));
}
function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > -1) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}
function setCookie(res, name, value, maxAge = 2592000) {
  res.setHeader('Set-Cookie', `${name}=${encodeURIComponent(value)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}`);
}
function clearCookie(res, name) {
  res.setHeader('Set-Cookie', `${name}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
}
async function readJson(req) {
  let body = '';
  for await (const chunk of req) body += chunk;
  if (!body) return {};
  return JSON.parse(body);
}
async function getSessionUser(req) {
  const pool = await dbReady;
  if (!pool) return null;
  const sid = parseCookies(req).sid;
  if (!sid) return null;
  const { rows } = await pool.query(
    `SELECT email FROM sessions WHERE sid=$1 AND expires_at > NOW()`,
    [sid]
  );
  return rows[0]?.email || null;
}

/* ================= GIGACHAT ================= */
async function getToken(authKey) {
  if (tokenCache.token && Date.now() < tokenCache.exp - 60000) return tokenCache.token;
  const res = await fetch(OAUTH_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept': 'application/json',
      'RqUID': crypto.randomUUID(),
      'Authorization': 'Basic ' + authKey.trim()
    },
    body: 'scope=GIGACHAT_API_PERS'
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`OAuth ${res.status}: ${text.slice(0, 300)}`);
  const data = JSON.parse(text);
  tokenCache = {
    token: data.access_token,
    exp: data.expires_at || (Date.now() + 25 * 60000)
  };
  return tokenCache.token;
}

async function apiFetch(pathname, token, options = {}) {
  let lastErr;
  for (const base of BASES) {
    try {
      const res = await fetch(base + pathname, {
        ...options,
        headers: { ...(options.headers || {}), Authorization: 'Bearer ' + token }
      });
      if (res.status === 404) { lastErr = new Error('404 on ' + base); continue; }
      return res;
    } catch (e) { lastErr = e; }
  }
  throw lastErr;
}

async function recognize({ authKey, model, base64, mimeType, cats }) {
  const token = await getToken(authKey);
  const buf = Buffer.from(base64, 'base64');

  const form = new FormData();
  form.append('file', new Blob([buf], { type: mimeType || 'image/jpeg' }), 'screen.jpg');
  form.append('purpose', 'general');
  const up = await apiFetch('/files', token, { method: 'POST', body: form });
  if (!up.ok) throw new Error(`Upload ${up.status}: ${(await up.text()).slice(0,300)}`);
  const file = await up.json();
  if (!file.id) throw new Error('Нет file_id в ответе: ' + JSON.stringify(file));

  const today = new Date().toISOString().slice(0, 10);
  const catList = (cats || []).map(c => `${c.id} (${c.name}${c.kw&&c.kw.length?'; слова: '+c.kw.join(', '):''})`).join(' | ');
  const prompt = `Ты — парсер банковских транзакций. На изображении скриншот истории операций банка или список покупок.

Извлеки ВСЕ списания (расходы). Для каждой операции верни:
- amount: положительное число (сумма в рублях, БЕЗ минуса)
- merchant: название магазина/получателя
- category: строго один ID из списка: ${catList}
- date: YYYY-MM-DD если видна, иначе ${today}
- note: краткое описание до 60 символов

Правила:
- Переводы себе и пополнения (плюсовые суммы) игнорируй.
- Сумма "-2" или даты/время — это НЕ сумма траты.
- Если категория не подходит — используй "other".
- Если на скриншоте несколько операций — верни их все.

Верни СТРОГО JSON без markdown:
{"transactions":[{"amount":number,"merchant":string,"category":string,"date":string,"note":string}]}`;

  const models = [...new Set([model, 'GigaChat-2-Max', 'GigaChat-2', 'GigaChat-2-Pro', 'GigaChat-Max', 'GigaChat'].filter(Boolean))];

  let lastErr = '';
  for (const m of models) {
    const chatRes = await apiFetch('/chat/completions', token, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: m,
        temperature: 0.1,
        messages: [{
          role: 'user',
          content: prompt,
          attachments: [file.id]
        }]
      })
    });
    const chatText = await chatRes.text();
    if (!chatRes.ok) {
      lastErr = `${m}: ${chatRes.status} ${chatText.slice(0, 180)}`;
      continue;
    }
    let chat;
    try { chat = JSON.parse(chatText); } catch { lastErr = 'bad json'; continue; }
    const answer = chat.choices?.[0]?.message?.content || '';
    if (!answer) { lastErr = `${m}: empty answer`; continue; }

    const cleaned = String(answer).replace(/```json/gi, '').replace(/```/g, '').trim();
    let parsed;
    try { parsed = JSON.parse(cleaned); }
    catch {
      const mm = cleaned.match(/\{[\s\S]*\}/);
      if (!mm) { lastErr = 'not JSON: ' + answer.slice(0, 120); continue; }
      try { parsed = JSON.parse(mm[0]); } catch { lastErr = 'not JSON'; continue; }
    }
    const arr = Array.isArray(parsed.transactions) ? parsed.transactions : (Array.isArray(parsed) ? parsed : []);
    return arr.map(t => ({
      amount: Math.abs(parseFloat(String(t.amount).replace(',', '.')) || 0),
      merchant: String(t.merchant || '').trim(),
      category: t.category || 'other',
      date: String(t.date || today).slice(0, 10),
      note: String(t.note || '').trim()
    })).filter(t => t.amount >= 1);
  }
  throw new Error('GigaChat не смог обработать: ' + lastErr);
}

/* ================= HTTP SERVER ================= */
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg'
};

const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-giga-key, x-giga-model');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  const urlPath = req.url.split('?')[0];

  /* ---------- CONFIG ---------- */
  if (req.method === 'GET' && urlPath === '/api/config') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ yandexAuth: false, hasEnvKey: !!process.env.GIGACHAT_AUTH_KEY }));
    return;
  }

  /* ---------- AUTH ---------- */
  if (req.method === 'POST' && urlPath === '/api/auth/register') {
    try {
      const pool = await dbReady;
      if (!pool) throw new Error('БД недоступна');
      const { email, password } = await readJson(req);
      const em = String(email || '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) throw new Error('Некорректная почта');
      if (!password || password.length < 4) throw new Error('Пароль минимум 4 символа');

      const exists = await pool.query('SELECT email FROM users WHERE email=$1', [em]);
      if (exists.rows.length) throw new Error('Пользователь уже существует');

      const passHash = hashPassword(password);
      await pool.query('INSERT INTO users (email, pass_hash) VALUES ($1, $2)', [em, passHash]);

      const sid = crypto.randomBytes(32).toString('hex');
      const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000);
      await pool.query('INSERT INTO sessions (sid, email, expires_at) VALUES ($1, $2, $3)', [sid, em, expires]);

      const st = await pool.query('SELECT state FROM budget_state WHERE user_id=$1', [em]);
      setCookie(res, 'sid', sid);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ user: { email: em }, state: st.rows[0]?.state || null }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  if (req.method === 'POST' && urlPath === '/api/auth/login') {
    try {
      const pool = await dbReady;
      if (!pool) throw new Error('БД недоступна');
      const { email, password } = await readJson(req);
      const em = String(email || '').trim().toLowerCase();
      const { rows } = await pool.query('SELECT email, pass_hash FROM users WHERE email=$1', [em]);
      if (!rows.length || !verifyPassword(password, rows[0].pass_hash)) {
        throw new Error('Неверная почта или пароль');
      }

      const sid = crypto.randomBytes(32).toString('hex');
      const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000);
      await pool.query('INSERT INTO sessions (sid, email, expires_at) VALUES ($1, $2, $3)', [sid, em, expires]);

      const st = await pool.query('SELECT state FROM budget_state WHERE user_id=$1', [em]);
      setCookie(res, 'sid', sid);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ user: { email: em }, state: st.rows[0]?.state || null }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  if (req.method === 'GET' && urlPath === '/api/auth/me') {
    try {
      const pool = await dbReady;
      if (!pool) throw new Error('БД недоступна');
      const em = await getSessionUser(req);
      if (!em) { res.writeHead(401, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: 'Не авторизован' })); return; }
      const st = await pool.query('SELECT state FROM budget_state WHERE user_id=$1', [em]);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ user: { email: em }, state: st.rows[0]?.state || null }));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  if (req.method === 'POST' && urlPath === '/api/auth/logout') {
    const sid = parseCookies(req).sid;
    if (sid) {
      try {
        const pool = await dbReady;
        if (pool) await pool.query('DELETE FROM sessions WHERE sid=$1', [sid]);
      } catch {}
    }
    clearCookie(res, 'sid');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  /* ---------- STATE SYNC ---------- */
  if (req.method === 'GET' && urlPath === '/api/state') {
    const pool = await dbReady;
    if (!pool) { res.writeHead(503); res.end(JSON.stringify({ error: 'БД недоступна' })); return; }
    const em = await getSessionUser(req);
    if (!em) { res.writeHead(401); res.end(JSON.stringify({ error: 'Не авторизован' })); return; }
    const { rows } = await pool.query('SELECT state FROM budget_state WHERE user_id=$1', [em]);
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ state: rows[0]?.state || null }));
    return;
  }

  if (req.method === 'PUT' && urlPath === '/api/state') {
    try {
      const pool = await dbReady;
      if (!pool) throw new Error('БД недоступна');
      const em = await getSessionUser(req);
      if (!em) { res.writeHead(401); res.end(JSON.stringify({ error: 'Не авторизован' })); return; }
      const { state } = await readJson(req);
      await pool.query(
        `INSERT INTO budget_state (user_id, state, updated_at) VALUES ($1, $2, NOW())
         ON CONFLICT (user_id) DO UPDATE SET state=$2, updated_at=NOW()`,
        [em, JSON.stringify(state || {})]
      );
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true }));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  /* ---------- GIGACHAT ---------- */
  if (req.method === 'POST' && urlPath === '/api/gigachat') {
    try {
      const data = await readJson(req);
      const authKey = process.env.GIGACHAT_AUTH_KEY || req.headers['x-giga-key'] || data.authKey;
      const model = req.headers['x-giga-model'] || data.model || 'GigaChat-2-Max';
      if (!authKey || authKey === 'env') throw new Error('Не задан GIGACHAT_AUTH_KEY в Layero');
      const txs = await recognize({
        authKey, model,
        base64: data.base64,
        mimeType: data.mimeType,
        cats: data.cats || []
      });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ transactions: txs }));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  /* ---------- STATIC ---------- */
  let filePath = path.join(ROOT, decodeURIComponent(urlPath));
  if (filePath.endsWith(path.sep) || urlPath === '/') filePath = path.join(ROOT, 'index.html');
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); res.end('Not found'); return; }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Сервер запущен на порту ${PORT}`);
});
