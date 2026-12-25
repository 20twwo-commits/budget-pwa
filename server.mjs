import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const PORT = process.env.PORT || 3000;
const ROOT = process.cwd();
const OAUTH_URL = 'https://ngw.devices.sberbank.ru:9443/api/v2/oauth';
const BASES = ['https://api.giga.chat/v1', 'https://gigachat.devices.sberbank.ru/api/v1'];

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
    for (const format of ['attachments', 'image_url']) {
      const msg = format === 'attachments'
        ? { role: 'user', content: prompt, attachments: [{ file_id: file.id, tools: [] }] }
        : { role: 'user', content: [
            { type: 'text', text: prompt },
            { type: 'image_url', image_url: { url: file.id } }
          ]};

      const chatRes = await apiFetch('/chat/completions', token, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: m,
          temperature: 0.1,
          messages: [msg]
        })
      });
      const chatText = await chatRes.text();
      if (!chatRes.ok) {
        lastErr = `${m}/${format}: ${chatRes.status} ${chatText.slice(0, 180)}`;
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
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  if (req.method === 'GET' && req.url === '/api/config') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ hasEnvKey: !!process.env.GIGACHAT_AUTH_KEY }));
    return;
  }

  if (req.method === 'POST' && req.url === '/api/gigachat') {
    try {
      let body = '';
      for await (const chunk of req) body += chunk;
      const data = JSON.parse(body);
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

  let filePath = path.join(ROOT, decodeURIComponent(req.url.split('?')[0]));
  if (filePath.endsWith(path.sep) || req.url === '/') filePath = path.join(ROOT, 'index.html');
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); res.end('Not found'); return; }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Сервер запущен на порту ${PORT}`);
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const iface of ifaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        console.log(`   Локально: http://${iface.address}:${PORT}`);
      }
    }
  }
});