import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const PORT = process.env.PORT || 3000;
const ROOT = process.cwd();
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');

const OAUTH_URL = 'https://ngw.devices.sberbank.ru:9443/api/v2/oauth';
const BASES = ['https://api.giga.chat/v1', 'https://gigachat.devices.sberbank.ru/api/v1'];

const DEFAULT_CATS = [
  {id:'food',name:'Продукты',icon:'🛒',limit:0,kw:['продукт','пятёрочка','пятерочка','магнит','лента','перекрёсток','ашан','вкусвилл','самокат','дикси','светофор']},
  {id:'cafe',name:'Кафе',icon:'☕',limit:0,kw:['кофе','кафе','ресторан','макдак','kfc','бургер','обед','ужин','шаурма','пицца','бар']},
  {id:'transport',name:'Транспорт',icon:'🚕',limit:0,kw:['такси','метро','бензин','заправка','автобус','карш','парковка','лукойл','газпромнефть']},
  {id:'utility',name:'ЖКХ / связь',icon:'🏠',limit:0,kw:['жкх','квартплата','свет','вода','газ','интернет','связь','мтс','билайн','мегафон','теле2']},
  {id:'health',name:'Здоровье',icon:'💊',limit:0,kw:['аптека','врач','анализ','больниц','лекарств','стоматолог']},
  {id:'fun',name:'Развлечения',icon:'🎬',limit:0,kw:['кино','игра','подписка','спорт','зал','концерт','spotify','youtube']},
  {id:'shop',name:'Покупки',icon:'🛍️',limit:0,kw:['одежда','кроссовки','техника','озон','wildberries','вайлдберриз','маркет']},
  {id:'other',name:'Прочее',icon:'📦',limit:0,kw:[]}
];

function defaultState() {
  return { income: 0, cats: JSON.parse(JSON.stringify(DEFAULT_CATS)), tx: [], onboarded: false };
}

/* ================= DB (JSON file, atomic write) ================= */
function loadDb() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    if (!fs.existsSync(DB_FILE)) return { users: [], sessions: {} };
    const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!Array.isArray(db.users)) db.users = [];
    if (!db.sessions || typeof db.sessions !== 'object') db.sessions = {};
    return db;
  } catch (e) {
    return { users: [], sessions: {} };
  }
}

function saveDb(db) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DB_FILE);
  } catch (e) {
    console.error('DB save error:', e.message);
  }
}

let db = loadDb();

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString('hex');
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function createSession(user) {
  const sid = crypto.randomBytes(24).toString('hex');
  db.sessions[sid] = { userId: user.id, exp: Date.now() + 30 * 24 * 3600 * 1000 };
  // чистим просроченные
  for (const k of Object.keys(db.sessions)) {
    if (db.sessions[k].exp < Date.now()) delete db.sessions[k];
  }
  saveDb(db);
  return sid;
}

function getAuthUser(req) {
  const cookies = parseCookies(req);
  const sid = cookies.sid;
  if (!sid) return null;
  const s = db.sessions[sid];
  if (!s || s.exp < Date.now()) return null;
  return db.users.find(u => u.id === s.userId) || null;
}

function cookieHeader(sid) {
  return `sid=${sid}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${30 * 24 * 3600}`;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', c => { body += c; if (body.length > 15 * 1024 * 1024) reject(new Error('too large')); });
    req.on('end', () => resolve(body));
    req.on('error', reject);
  });
}

function json(res, code, obj, extraHeaders = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(obj));
}

/* ================= GIGACHAT ================= */
let tokenCache = { token: '', exp: 0 };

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
  tokenCache = { token: data.access_token, exp: data.expires_at || (Date.now() + 25 * 60000) };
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

async function uploadFile(token, buf, mimeType) {
  const form = new FormData();
  form.append('file', new Blob([buf], { type: mimeType || 'image/jpeg' }), 'screen.jpg');
  form.append('purpose', 'general');
  const up = await apiFetch('/files', token, { method: 'POST', body: form });
  const text = await up.text();
  if (!up.ok) throw new Error(`Upload ${up.status}: ${text.slice(0, 300)}`);
  const file = JSON.parse(text);
  if (!file.id) throw new Error('Нет file_id в ответе: ' + text.slice(0, 200));
  return file.id;
}

async function recognize({ authKey, model, base64, mimeType, cats }) {
  const token = await getToken(authKey);
  const buf = Buffer.from(base64, 'base64');
  const fileId = await uploadFile(token, buf, mimeType);

  const today = new Date().toISOString().slice(0, 10);
  const catList = (cats || []).map(c =>
    `${c.id} (${c.name}${c.kw && c.kw.length ? '; слова: ' + c.kw.join(', ') : ''})`
  ).join(' | ');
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

  const models = [...new Set([
    model, 'GigaChat-2-Max', 'GigaChat-2', 'GigaChat-2-Pro',
    'GigaChat-Max', 'GigaChat', 'gigachat-2-max', 'gigachat'
  ].filter(Boolean))];

  const dataUrl = `data:${mimeType || 'image/jpeg'};base64,${base64}`;

  const attempts = [
    (m) => ({
      model: m,
      temperature: 0.1,
      messages: [{ role: 'user', content: prompt, attachments: [fileId] }]
    }),
    (m) => ({
      model: m,
      temperature: 0.1,
      messages: [{ role: 'user', content: prompt, attachments: [{ file_id: fileId }] }]
    }),
    (m) => ({
      model: m,
      temperature: 0.1,
      messages: [{
        role: 'user',
        content: [
          { type: 'text', text: prompt },
          { type: 'image_url', image_url: { url: dataUrl } }
        ]
      }]
    })
  ];

  let lastErr = '';
  for (const m of models) {
    for (let i = 0; i < attempts.length; i++) {
      const payload = attempts[i](m);
      const chatRes = await apiFetch('/chat/completions', token, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const chatText = await chatRes.text();
      if (!chatRes.ok) {
        lastErr = `${m}/fmt${i + 1}: ${chatRes.status} ${chatText.slice(0, 180)}`;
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
  }
  throw new Error('GigaChat не смог обработать: ' + lastErr);
}

/* ================= YANDEX OAUTH (опционально) ================= */
function publicBaseUrl(req) {
  const proto = req.headers['x-forwarded-proto'] || 'http';
  const host = req.headers['x-forwarded-host'] || req.headers.host;
  return `${proto}://${host}`;
}

async function handleYandexCallback(req, res, urlObj) {
  const clientId = process.env.YANDEX_CLIENT_ID;
  const clientSecret = process.env.YANDEX_CLIENT_SECRET;
  const code = urlObj.searchParams.get('code');
  const redirectUri = process.env.YANDEX_REDIRECT_URI || `${publicBaseUrl(req)}/api/auth/yandex/callback`;

  if (!clientId || !clientSecret || !code) {
    res.writeHead(302, { Location: '/?auth_error=yandex' });
    res.end();
    return;
  }

  try {
    const tr = await fetch('https://oauth.yandex.ru/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri
      })
    });
    const tdata = await tr.json();
    if (!tdata.access_token) throw new Error('no access_token');

    const ir = await fetch('https://login.yandex.ru/info?format=json', {
      headers: { Authorization: 'OAuth ' + tdata.access_token }
    });
    const info = await ir.json();
    const email = (info.default_email || (info.login ? info.login + '@yandex.ru' : '')).toLowerCase();
    if (!email) throw new Error('no email');

    let user = db.users.find(u => u.email === email);
    if (!user) {
      user = {
        id: crypto.randomUUID(),
        email,
        provider: 'yandex',
        state: defaultState(),
        createdAt: Date.now()
      };
      db.users.push(user);
    }
    const sid = createSession(user);
    res.writeHead(302, {
      'Set-Cookie': cookieHeader(sid),
      'Location': '/'
    });
    res.end();
  } catch (e) {
    console.error('Yandex auth error:', e.message);
    res.writeHead(302, { Location: '/?auth_error=yandex' });
    res.end();
  }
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
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  const urlObj = new URL(req.url, 'http://localhost');
  const pathname = decodeURIComponent(urlObj.pathname);

  /* --- CONFIG --- */
  if (req.method === 'GET' && pathname === '/api/config') {
    return json(res, 200, {
      hasEnvKey: !!process.env.GIGACHAT_AUTH_KEY,
      yandexAuth: !!(process.env.YANDEX_CLIENT_ID && process.env.YANDEX_CLIENT_SECRET)
    });
  }

  /* --- AUTH: REGISTER --- */
  if (req.method === 'POST' && pathname === '/api/auth/register') {
    try {
      const body = JSON.parse(await readBody(req));
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email.includes('@')) return json(res, 400, { error: 'Некорректная почта' });
      if (password.length < 4) return json(res, 400, { error: 'Пароль минимум 4 символа' });
      if (db.users.some(u => u.email === email)) return json(res, 400, { error: 'Такой пользователь уже есть' });

      const salt = crypto.randomBytes(16).toString('hex');
      const user = {
        id: crypto.randomUUID(),
        email,
        provider: 'email',
        salt,
        passHash: hashPassword(password, salt),
        state: defaultState(),
        createdAt: Date.now()
      };
      db.users.push(user);
      const sid = createSession(user);
      return json(res, 200, { user: { id: user.id, email: user.email }, state: user.state },
        { 'Set-Cookie': cookieHeader(sid) });
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  }

  /* --- AUTH: LOGIN --- */
  if (req.method === 'POST' && pathname === '/api/auth/login') {
    try {
      const body = JSON.parse(await readBody(req));
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const user = db.users.find(u => u.email === email && u.provider === 'email');
      if (!user) return json(res, 400, { error: 'Неверная почта или пароль' });
      const hash = hashPassword(password, user.salt);
      if (hash !== user.passHash) return json(res, 400, { error: 'Неверная почта или пароль' });

      const sid = createSession(user);
      return json(res, 200, { user: { id: user.id, email: user.email }, state: user.state },
        { 'Set-Cookie': cookieHeader(sid) });
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  }

  /* --- AUTH: LOGOUT --- */
  if (req.method === 'POST' && pathname === '/api/auth/logout') {
    const cookies = parseCookies(req);
    if (cookies.sid) { delete db.sessions[cookies.sid]; saveDb(db); }
    return json(res, 200, { ok: true }, { 'Set-Cookie': 'sid=; HttpOnly; Path=/; Max-Age=0' });
  }

  /* --- AUTH: ME --- */
  if (req.method === 'GET' && pathname === '/api/auth/me') {
    const user = getAuthUser(req);
    if (!user) return json(res, 401, { error: 'Не авторизован' });
    return json(res, 200, { user: { id: user.id, email: user.email }, state: user.state });
  }

  /* --- AUTH: YANDEX --- */
  if (req.method === 'GET' && pathname === '/api/auth/yandex') {
    const clientId = process.env.YANDEX_CLIENT_ID;
    if (!clientId) return json(res, 400, { error: 'Яндекс OAuth не настроен' });
    const redirectUri = process.env.YANDEX_REDIRECT_URI || `${publicBaseUrl(req)}/api/auth/yandex/callback`;
    const authUrl = 'https://oauth.yandex.ru/authorize?' + new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri
    }).toString();
    res.writeHead(302, { Location: authUrl });
    return res.end();
  }
  if (req.method === 'GET' && pathname === '/api/auth/yandex/callback') {
    return handleYandexCallback(req, res, urlObj);
  }

  /* --- STATE --- */
  if (req.method === 'PUT' && pathname === '/api/state') {
    const user = getAuthUser(req);
    if (!user) return json(res, 401, { error: 'Не авторизован' });
    try {
      const body = JSON.parse(await readBody(req));
      if (!body.state || typeof body.state !== 'object') return json(res, 400, { error: 'bad state' });
      user.state = body.state;
      saveDb(db);
      return json(res, 200, { ok: true });
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  }

  /* --- GIGACHAT --- */
  if (req.method === 'POST' && pathname === '/api/gigachat') {
    const user = getAuthUser(req);
    if (!user && process.env.ALLOW_ANON_GIGACHAT !== '1') {
      return json(res, 401, { error: 'Войдите в аккаунт, чтобы использовать ИИ' });
    }
    try {
      const data = JSON.parse(await readBody(req));
      const authKey = process.env.GIGACHAT_AUTH_KEY;
      if (!authKey) throw new Error('Не задан GIGACHAT_AUTH_KEY в Layero');
      const txs = await recognize({
        authKey,
        model: process.env.GIGACHAT_MODEL || 'GigaChat-2-Max',
        base64: data.base64,
        mimeType: data.mimeType,
        cats: data.cats || []
      });
      return json(res, 200, { transactions: txs });
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  }

  /* --- STATIC --- */
  let rel = pathname === '/' ? '/index.html' : pathname;
  const filePath = path.join(ROOT, path.normalize(rel));
  if (!filePath.startsWith(ROOT)) { res.writeHead(403); res.end('Forbidden'); return; }

  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); res.end('Not found'); return; }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Сервер запущен на порту ${PORT}, БД: ${DB_FILE}`);
});
