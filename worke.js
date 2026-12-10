/**
 * Config Gateway — Cloudflare Worker
 *
 * A small admin panel that stores proxy configs (vless / vmess / trojan over
 * WebSocket) and, for every config, generates two Cloudflare-fronted
 * equivalents that point at this Worker:
 *   1) WS + TLS on port 443
 *   2) plain WS on port 80
 * The Worker then relays the WebSocket to the real upstream server.
 *
 *   client -> Cloudflare (this Worker) -> upstream (e.g. Fastly) -> server
 *
 * ── Setup ────────────────────────────────────────────────────────────────
 * 1. Create a KV namespace and bind it to the Worker with the name:  DB
 * 2. Add these secrets / variables (Settings -> Variables and Secrets):
 *      ADMIN_USER      panel username                       (required)
 *      ADMIN_PASS      panel password                       (required)
 *      ADMIN_PATH      panel URL path, default "/panel"     (optional)
 *      SESSION_SECRET  random string for signing cookies    (optional)
 * 3. Attach a Custom Domain to the Worker.
 *    For port 80 to work, turn OFF "Always Use HTTPS" for that domain.
 * 4. Open https://YOUR-DOMAIN/panel
 *
 * Reserved paths (do not use them as ADMIN_PATH): /w/*  /sub/*
 */

const SESSION_TTL = 60 * 60 * 12; // seconds
const MAX_CONFIGS = 200;
const MAX_LINES_PER_ADD = 50;
const LOGIN_MAX_FAILS = 5;
const LOGIN_BLOCK_SECONDS = 900;
const CHECK_TIMEOUT_MS = 8000;
const MAX_LINE_LEN = 4096;
const MAX_BODY_BYTES = 256 * 1024;
const VMESS_SCY = new Set(['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero']);
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
const CF_HTTPS_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]);
const CF_HTTP_PORTS = new Set([80, 8080, 8880, 2052, 2082, 2086, 2095]);
const enc = new TextEncoder();

/* ───────────────────────────── entry point ───────────────────────────── */

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (err) {
      console.error((err && err.stack) || err);
      return text('Internal Server Error', 500);
    }
  },
};

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const adminPath = getAdminPath(env);

  if (path.startsWith('/w/')) return proxy(request, env, url);
  if (path.startsWith('/sub/')) return subscription(env, url);
  if (path === adminPath || path.startsWith(adminPath + '/')) {
    return admin(request, env, url, adminPath);
  }
  return text('Not Found', 404);
}

/* ───────────────────────────── small helpers ───────────────────────────── */

function text(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
}

function getAdminPath(env) {
  let p = String(env.ADMIN_PATH || '/panel').trim();
  if (!p.startsWith('/')) p = '/' + p;
  p = p.replace(/\/+$/, '');
  // /w and /sub are reserved for the relay and the subscription endpoint
  if (!p || !/^\/[A-Za-z0-9_\-\/]*$/.test(p) || /^\/(w|sub)(\/|$)/.test(p)) p = '/panel';
  return p;
}

function randomString(len) {
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  let out = '';
  for (const b of bytes) out += B32[b & 31]; // 32 symbols: no modulo bias
  return out;
}

function b64enc(str) {
  let s = '';
  for (const b of enc.encode(str)) s += String.fromCharCode(b);
  return btoa(s);
}

function b64dec(str) {
  let s = String(str).trim().replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

function toB64u(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64u(str) {
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function safeEqual(a, b) {
  const [x, y] = await Promise.all(
    [a, b].map(async (s) => new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(String(s))))),
  );
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// Reads the body with a hard byte cap (checks Content-Length first, then
// counts bytes while streaming, so oversized bodies are never fully buffered).
async function readJSON(request) {
  try {
    const declared = Number(request.headers.get('Content-Length'));
    if (declared > MAX_BODY_BYTES || !request.body) return null;
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
    const buf = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      buf.set(c, off);
      off += c.byteLength;
    }
    return JSON.parse(new TextDecoder().decode(buf));
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}

// Used for state-changing requests only: browsers always send Origin on
// non-GET fetches, so a missing or different Origin (scheme included) is refused.
function sameOrigin(request, url) {
  const origin = request.headers.get('Origin');
  if (!origin) return false;
  try {
    return new URL(origin).origin === url.origin;
  } catch {
    return false;
  }
}

/* ───────────────────────────── sessions ───────────────────────────── */

async function hmacKey(env) {
  const secret = env.SESSION_SECRET || `${env.ADMIN_USER}\n${env.ADMIN_PASS}`;
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function createSession(env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  const payload = `${exp}.${randomString(16)}`;
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(payload));
  return `${payload}.${toB64u(sig)}`;
}

async function verifySession(env, token) {
  if (!token) return false;
  const p = token.split('.');
  if (p.length !== 3) return false;
  const exp = Number(p[0]);
  if (!Number.isFinite(exp) || exp < Date.now() / 1000) return false;
  try {
    return await crypto.subtle.verify('HMAC', await hmacKey(env), fromB64u(p[2]), enc.encode(`${p[0]}.${p[1]}`));
  } catch {
    return false;
  }
}

function sessionCookie(value, adminPath, maxAge) {
  return `sid=${value}; Path=${adminPath}; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;
}

/* ───────────────────────────── storage ───────────────────────────── */
// Everything lives in two KV keys ("configs", "settings") so a single
// request never needs more than a couple of KV operations.

async function loadConfigs(env, cacheTtl) {
  const opts = cacheTtl ? { type: 'json', cacheTtl } : { type: 'json' };
  return (await env.DB.get('configs', opts)) || [];
}

async function saveConfigs(env, list) {
  await env.DB.put('configs', JSON.stringify(list));
}

async function loadSettings(env) {
  const s = (await env.DB.get('settings', { type: 'json' })) || {};
  if (!s.subToken) {
    s.subToken = randomString(24);
    await env.DB.put('settings', JSON.stringify(s));
  }
  return s;
}

async function saveSettings(env, s) {
  await env.DB.put('settings', JSON.stringify(s));
}

/* ───────────────────────────── link parsing ───────────────────────────── */

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const isIPv4 = (h) => IPV4.test(h);
const isIPv6 = (h) => {
  if (!h.includes(':') || !/^[0-9a-f:.]+$/.test(h)) return false;
  try {
    new URL(`http://[${h}]/`);
    return true;
  } catch {
    return false;
  }
};
const isIP = (h) => isIPv4(h) || isIPv6(h) || h.includes(':');
const normHost = (h) => String(h || '').trim().toLowerCase().replace(/^\[|\]$/g, '');

// A real DNS name: >= 2 labels, each 1-63 chars of [a-z0-9-] not starting or
// ending with '-', and a final label that is not purely numeric.
function isValidHostname(h) {
  if (!h || h.length > 253) return false;
  const labels = h.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return false;
  return /[a-z]/.test(labels[labels.length - 1]);
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function parseConfig(raw) {
  raw = raw.trim();
  if (raw.length > MAX_LINE_LEN) throw new Error(`طول لینک بیشتر از ${MAX_LINE_LEN} کاراکتر است`);
  const m = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (!m) throw new Error('فرمت لینک نامعتبر است');
  const scheme = m[1].toLowerCase();
  let cfg;
  if (scheme === 'vmess') cfg = parseVmess(raw);
  else if (scheme === 'vless' || scheme === 'trojan') cfg = parseUrlStyle(raw, scheme);
  else throw new Error(`پروتکل ${scheme} پشتیبانی نمی‌شود (فقط vless / vmess / trojan روی ws)`);
  return finalize(cfg, raw);
}

function parseUrlStyle(raw, protocol) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('لینک قابل خواندن نیست');
  }
  const q = u.searchParams;
  const type = (q.get('type') || 'tcp').toLowerCase();
  if (type !== 'ws') throw new Error(`فقط transport از نوع ws پشتیبانی می‌شود (این کانفیگ: ${type})`);
  const security = (q.get('security') || (protocol === 'trojan' ? 'tls' : 'none')).toLowerCase();
  if (security !== 'tls' && security !== 'none') throw new Error(`security=${security} قابل عبور از Worker نیست`);
  let secret = safeDecode(u.username || '');
  if (u.password) secret += ':' + safeDecode(u.password);
  if (!secret) throw new Error(protocol === 'trojan' ? 'رمز trojan پیدا نشد' : 'UUID پیدا نشد');
  const name = safeDecode((u.hash || '').slice(1));
  return {
    protocol,
    secret,
    address: u.hostname,
    port: Number(u.port) || (security === 'tls' ? 443 : 80),
    tls: security === 'tls',
    wsHost: q.get('host') || '',
    sni: q.get('sni') || q.get('peer') || '',
    path: q.get('path') || '/',
    fp: q.get('fp') || '',
    enc: protocol === 'vless' ? q.get('encryption') || 'none' : '',
    name,
  };
}

function parseVmess(raw) {
  let j;
  try {
    j = JSON.parse(b64dec(raw.slice('vmess://'.length)));
  } catch {
    throw new Error('لینک vmess قابل decode نیست');
  }
  const net = String(j.net || 'tcp').toLowerCase();
  if (net !== 'ws') throw new Error(`فقط transport از نوع ws پشتیبانی می‌شود (این کانفیگ: ${net})`);
  if (!j.id) throw new Error('UUID پیدا نشد');
  const tls = String(j.tls || '').toLowerCase() === 'tls';
  const aid = Number(j.aid || 0);
  if (!Number.isInteger(aid) || aid < 0 || aid > 65535) throw new Error('مقدار aid نامعتبر است');
  const scy = String(j.scy || 'auto').toLowerCase();
  if (!VMESS_SCY.has(scy)) throw new Error(`مقدار scy نامعتبر است (${scy.slice(0, 30)})`);
  return {
    protocol: 'vmess',
    secret: String(j.id),
    address: String(j.add || ''),
    port: Number(j.port) || (tls ? 443 : 80),
    tls,
    wsHost: String(j.host || ''),
    sni: String(j.sni || ''),
    path: String(j.path || '/'),
    fp: String(j.fp || ''),
    aid,
    scy,
    name: String(j.ps || ''),
  };
}

function finalize(c, raw) {
  const address = normHost(c.address);
  const connectHost = normHost(c.wsHost || c.sni || address);
  if (!connectHost) throw new Error('آدرس سرور پیدا نشد');
  if (isIP(connectHost)) {
    throw new Error('آدرس upstream یک IP است؛ Worker فقط به دامنه وصل می‌شود و باید یک دامنه در Host یا SNI باشد');
  }
  if (!isValidHostname(connectHost)) throw new Error(`نام دامنه‌ی «${connectHost.slice(0, 60)}» معتبر نیست`);
  if (!Number.isInteger(c.port) || c.port < 1 || c.port > 65535) throw new Error('پورت نامعتبر است');

  const warnings = [];
  if (address && address !== connectHost) {
    warnings.push(`Worker به «${connectHost}» وصل می‌شود، نه «${address}» (از DNS عادی resolve می‌شود)`);
  }
  if (c.sni && normHost(c.sni) !== connectHost) {
    warnings.push('SNI با Host فرق دارد؛ Worker نمی‌تواند SNI جدا ست کند');
  }
  const okPort = c.tls ? CF_HTTPS_PORTS.has(c.port) : CF_HTTP_PORTS.has(c.port);
  if (!okPort) {
    warnings.push(
      `پورت ${c.port} جزو پورت‌های Cloudflare نیست؛ اگر دامنه‌ی مقصد پشت پروکسی Cloudflare باشد کار نمی‌کند، ` +
        'ولی با DNS-only ممکن است کار کند. با دکمه «تست» بررسی کن',
    );
  }

  // Always an absolute path on the upstream host: "//x" would otherwise be
  // read as a protocol-relative URL when the upstream URL is built.
  const path = '/' + c.path.replace(/^\/+/, '').replace(/\\/g, '/');
  const name = (c.name || `${c.protocol}-${connectHost}`).replace(/[\u0000-\u001f]/g, '').slice(0, 60);

  const cfg = {
    id: randomString(10),
    protocol: c.protocol,
    name,
    secret: c.secret,
    host: connectHost,
    port: c.port,
    tls: c.tls,
    path,
    fp: c.fp || '',
    enc: c.enc || '',
    aid: c.aid || 0,
    scy: c.scy || '',
    enabled: true,
    warnings,
    raw,
    createdAt: Date.now(),
  };
  return cfg;
}

// Two configs are duplicates only if every field that ends up in a generated
// link is identical (vmess aid/scy, vless encryption and fingerprint included).
const sameUpstream = (a, b) =>
  a.protocol === b.protocol && a.secret === b.secret && a.host === b.host &&
  a.port === b.port && a.path === b.path && a.tls === b.tls &&
  (a.aid || 0) === (b.aid || 0) && (a.scy || '') === (b.scy || '') &&
  (a.enc || '') === (b.enc || '') && (a.fp || '') === (b.fp || '');

/* ───────────────────────────── link generation ───────────────────────────── */

function effective(settings, reqHost) {
  const host = settings.publicHost || reqHost;
  return { host, address: settings.address || host };
}

function buildLinks(cfg, host, address) {
  return { tls: buildLink(cfg, host, address, true), plain: buildLink(cfg, host, address, false) };
}

function buildLink(cfg, host, address, tls) {
  const port = tls ? 443 : 80;
  const path = '/w/' + cfg.id;
  const label = cfg.name + (tls ? ' • TLS-443' : ' • WS-80');
  const addr = address.includes(':') && !address.startsWith('[') ? `[${address}]` : address;
  const fp = cfg.fp || 'chrome';

  if (cfg.protocol === 'vmess') {
    const obj = {
      v: '2', ps: label, add: address, port: String(port), id: cfg.secret,
      aid: String(cfg.aid || 0), scy: cfg.scy || 'auto', net: 'ws', type: 'none',
      host, path, tls: tls ? 'tls' : '', sni: tls ? host : '', alpn: tls ? 'http/1.1' : '', fp: tls ? fp : '',
    };
    return 'vmess://' + b64enc(JSON.stringify(obj));
  }

  const q = new URLSearchParams();
  if (cfg.protocol === 'vless') q.set('encryption', cfg.enc || 'none');
  q.set('security', tls ? 'tls' : 'none');
  if (tls) {
    q.set('sni', host);
    q.set('fp', fp);
    q.set('alpn', 'http/1.1');
  }
  q.set('type', 'ws');
  q.set('host', host);
  q.set('path', path);
  const cred = cfg.protocol === 'trojan' ? encodeURIComponent(cfg.secret) : cfg.secret;
  return `${cfg.protocol}://${cred}@${addr}:${port}?${q}#${encodeURIComponent(label)}`;
}

async function buildState(env, url, configs, settings) {
  const { host, address } = effective(settings, url.hostname);
  return {
    host,
    address,
    subUrl: `https://${settings.publicHost || url.host}/sub/${settings.subToken}`,
    settings: { publicHost: settings.publicHost || '', address: settings.address || '' },
    configs: configs.map((c) => ({
      id: c.id,
      name: c.name,
      protocol: c.protocol,
      upstream: upstreamURL(c),
      enabled: c.enabled,
      warnings: c.warnings || [],
      createdAt: c.createdAt,
      links: buildLinks(c, host, address),
    })),
  };
}

/* ───────────────────────────── proxy (the actual relay) ───────────────────────────── */

// Built with the URL class (not string concatenation); cfg.path is always an
// absolute path that may carry its own query string (e.g. "/ws?ed=2048").
function upstreamURL(cfg) {
  const base = new URL(`${cfg.tls ? 'https' : 'http'}://${cfg.host}`);
  base.port = String(cfg.port); // default ports are dropped automatically
  return new URL(cfg.path, base).toString();
}

async function proxy(request, env, url) {
  if (!env.DB) return text('Service unavailable', 503);
  // exactly /w/<id> — nothing may follow the id
  const m = url.pathname.match(/^\/w\/([a-z2-7]{6,16})$/);
  if (!m) return text('Not Found', 404);
  if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return text('Not Found', 404);

  const list = await loadConfigs(env, 60);
  const cfg = list.find((c) => c.id === m[1]);
  if (!cfg || !cfg.enabled) return text('Not Found', 404);

  try {
    const target = new URL(upstreamURL(cfg));
    // keep any query parameters the client added; the config's own query stays first
    if (url.search) for (const [k, v] of url.searchParams) target.searchParams.append(k, v);
    return await fetch(new Request(target.toString(), request));
  } catch {
    return text('Bad Gateway', 502);
  }
}

async function checkUpstream(cfg) {
  const started = Date.now();
  try {
    const res = await fetch(upstreamURL(cfg), {
      headers: { Upgrade: 'websocket' },
      signal: AbortSignal.timeout(CHECK_TIMEOUT_MS),
    });
    const ms = Date.now() - started;
    if (res.status === 101 && res.webSocket) {
      try {
        res.webSocket.accept();
        res.webSocket.close(1000, 'check');
      } catch {}
      // Only the WebSocket handshake is verified. The UUID / password is never
      // sent, so authentication is NOT checked by this test.
      return { ok: true, status: 101, ms, message: 'Handshake برقرار شد (UUID یا رمز بررسی نشده است)' };
    }
    let hint = 'سرور WebSocket را نپذیرفت';
    if (res.status === 404) hint = 'مسیر (path) اشتباه است';
    else if (res.status === 403 || res.status === 421) hint = 'Host/SNI یا دامنه توسط سرور قبول نشد';
    else if (res.status === 400) hint = 'سرور درخواست را رد کرد (path یا Host را بررسی کن)';
    else if (res.status >= 520 && res.status <= 530) hint = 'Cloudflare نتوانست به origin برسد (پورت/دامنه را بررسی کن)';
    else if (res.status >= 500) hint = 'خطای سمت upstream';
    return { ok: false, status: res.status, ms, message: `${hint} (HTTP ${res.status})` };
  } catch (e) {
    const timeout = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
    return { ok: false, status: 0, ms: Date.now() - started, message: timeout ? 'تایم‌اوت: پاسخی از upstream نیامد' : 'اتصال به upstream ناموفق بود' };
  }
}

/* ───────────────────────────── subscription ───────────────────────────── */

async function subscription(env, url) {
  if (!env.DB) return text('Not Found', 404);
  const token = url.pathname.slice('/sub/'.length);
  const settings = (await env.DB.get('settings', { type: 'json' })) || {};
  if (!settings.subToken || !(await safeEqual(token, settings.subToken))) return text('Not Found', 404);

  const only = url.searchParams.get('only');
  const { host, address } = effective(settings, url.hostname);
  const lines = [];
  for (const c of await loadConfigs(env)) {
    if (!c.enabled) continue;
    if (only !== 'plain') lines.push(buildLink(c, host, address, true));
    if (only !== 'tls') lines.push(buildLink(c, host, address, false));
  }
  return new Response(b64enc(lines.join('\n')), {
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'profile-update-interval': '6',
    },
  });
}

/* ───────────────────────────── admin: page + API ───────────────────────────── */

async function admin(request, env, url, adminPath) {
  const sub = url.pathname.slice(adminPath.length) || '/';

  if (sub === '/') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return text('Method Not Allowed', 405);
    const res = page(adminPath);
    return request.method === 'HEAD' ? new Response(null, { headers: res.headers }) : res;
  }
  if (sub.startsWith('/api/')) {
    const missing = ['DB', 'ADMIN_USER', 'ADMIN_PASS'].filter((k) => !env[k]);
    if (missing.length) {
      return json({ error: 'تنظیمات ناقص است: ' + missing.join(', ') + ' را در Worker اضافه کن.' }, 503);
    }
    return api(request, env, url, adminPath, sub);
  }
  return text('Not Found', 404);
}

async function api(request, env, url, adminPath, sub) {
  const method = request.method;

  if (method !== 'GET' && (request.headers.get('X-Requested-With') !== 'panel' || !sameOrigin(request, url))) {
    return json({ error: 'درخواست نامعتبر' }, 403);
  }

  if (sub === '/api/login' && method === 'POST') return login(request, env, adminPath);
  if (sub === '/api/logout' && method === 'POST') {
    return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', adminPath, 0) });
  }

  if (!(await verifySession(env, getCookie(request, 'sid')))) return json({ error: 'unauthorized' }, 401);

  if (sub === '/api/state' && method === 'GET') {
    const [configs, settings] = await Promise.all([loadConfigs(env), loadSettings(env)]);
    return json(await buildState(env, url, configs, settings));
  }

  if (sub === '/api/export' && method === 'GET') {
    const configs = await loadConfigs(env);
    return text(configs.map((c) => c.raw).join('\n') + '\n', 200, {
      'content-disposition': 'attachment; filename="configs.txt"',
    });
  }

  if (sub === '/api/configs' && method === 'POST') return addConfigs(request, env, url);

  const m = sub.match(/^\/api\/configs\/([a-z2-7]{6,16})(\/check)?$/);
  if (m) {
    const id = m[1];
    const list = await loadConfigs(env);
    const idx = list.findIndex((c) => c.id === id);
    if (idx < 0) return json({ error: 'کانفیگ پیدا نشد' }, 404);

    if (m[2] && method === 'POST') return json(await checkUpstream(list[idx]));

    if (!m[2] && method === 'PATCH') {
      const body = (await readJSON(request)) || {};
      if (typeof body.name === 'string') {
        const name = body.name.replace(/[\u0000-\u001f]/g, '').trim().slice(0, 60);
        if (!name) return json({ error: 'نام نمی‌تواند خالی باشد' }, 400);
        list[idx].name = name;
      }
      if (typeof body.enabled === 'boolean') list[idx].enabled = body.enabled;
      await saveConfigs(env, list);
      return json({ state: await buildState(env, url, list, await loadSettings(env)) });
    }

    if (!m[2] && method === 'DELETE') {
      list.splice(idx, 1);
      await saveConfigs(env, list);
      return json({ state: await buildState(env, url, list, await loadSettings(env)) });
    }
  }

  if (sub === '/api/settings' && method === 'PUT') {
    const body = (await readJSON(request)) || {};
    const settings = await loadSettings(env);
    // publicHost: a domain name only. address: a domain, IPv4 or IPv6. No ports, no URLs.
    const publicHost = normHost(body.publicHost);
    if (publicHost && !isValidHostname(publicHost)) {
      return json({ error: 'دامنه‌ی عمومی معتبر نیست (فقط نام دامنه، بدون پورت و بدون http://)' }, 400);
    }
    const address = normHost(body.address);
    if (address && !isValidHostname(address) && !isIPv4(address) && !isIPv6(address)) {
      return json({ error: 'آدرس اتصال باید دامنه، IPv4 یا IPv6 معتبر باشد (بدون پورت)' }, 400);
    }
    settings.publicHost = publicHost;
    settings.address = address;
    await saveSettings(env, settings);
    return json({ state: await buildState(env, url, await loadConfigs(env), settings) });
  }

  if (sub === '/api/settings/rotate' && method === 'POST') {
    const settings = await loadSettings(env);
    settings.subToken = randomString(24);
    await saveSettings(env, settings);
    return json({ state: await buildState(env, url, await loadConfigs(env), settings) });
  }

  return json({ error: 'Not found' }, 404);
}

async function login(request, env, adminPath) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const rlKey = 'rl:' + ip;
  const fails = Number(await env.DB.get(rlKey)) || 0;
  if (fails >= LOGIN_MAX_FAILS) {
    return json({ error: 'تلاش‌های ناموفق زیاد بود؛ ۱۵ دقیقه بعد دوباره امتحان کن.' }, 429);
  }
  const body = (await readJSON(request)) || {};
  const okUser = await safeEqual(body.user || '', env.ADMIN_USER);
  const okPass = await safeEqual(body.pass || '', env.ADMIN_PASS);
  if (!(okUser && okPass)) {
    try {
      // KV allows ~1 write/sec per key; a rejected write must not turn a
      // wrong password into a 500, so failures here are ignored on purpose.
      await env.DB.put(rlKey, String(fails + 1), { expirationTtl: LOGIN_BLOCK_SECONDS });
    } catch {}
    return json({ error: 'نام کاربری یا رمز عبور اشتباه است.' }, 401);
  }
  if (fails) await env.DB.delete(rlKey);
  const token = await createSession(env);
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie(token, adminPath, SESSION_TTL) });
}

async function addConfigs(request, env, url) {
  const body = await readJSON(request);
  const input = body && typeof body.text === 'string' ? body.text : '';
  const lines = input.split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith('#'));
  if (!lines.length) return json({ error: 'هیچ لینکی وارد نشده است' }, 400);
  if (lines.length > MAX_LINES_PER_ADD) return json({ error: `در هر بار حداکثر ${MAX_LINES_PER_ADD} لینک` }, 400);

  const list = await loadConfigs(env);
  const errors = [];
  const failed = [];
  let added = 0;
  for (const line of lines) {
    try {
      if (list.length >= MAX_CONFIGS) throw new Error(`به سقف ${MAX_CONFIGS} کانفیگ رسیده‌ای`);
      const cfg = parseConfig(line);
      if (list.some((x) => sameUpstream(x, cfg))) throw new Error('این کانفیگ قبلاً اضافه شده است');
      list.push(cfg);
      added++;
    } catch (e) {
      errors.push({ line: line.length > 64 ? line.slice(0, 64) + '…' : line, error: e.message });
      failed.push(line);
    }
  }
  if (added) await saveConfigs(env, list);
  const state = await buildState(env, url, list, await loadSettings(env));
  return json({ added, errors, failed, state });
}

/* ───────────────────────────── panel UI ───────────────────────────── */

function page(adminPath) {
  const nonce = randomString(16);
  const html =
    '<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<meta name="robots" content="noindex,nofollow"><meta name="color-scheme" content="light dark">' +
    '<title>Config Gateway</title>' +
    `<style nonce="${nonce}">${CSS}</style></head><body>` +
    `<div id="app" data-base="${adminPath}"></div>` +
    `<script nonce="${nonce}">${CLIENT_JS}</script></body></html>`;
  return new Response(html, {
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      'content-security-policy':
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; ` +
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  });
}

const CSS = String.raw`
:root{--bg:#f4f5f9;--card:#fff;--text:#1a1d29;--muted:#6b7280;--line:#e3e6ee;--pri:#4f46e5;--pri-t:#fff;--ok:#059669;--bad:#dc2626;--warn:#b45309;--code:#f0f2f8;--shadow:0 1px 2px rgba(16,24,40,.06),0 8px 24px rgba(16,24,40,.06)}
@media (prefers-color-scheme:dark){:root{--bg:#0f1117;--card:#181b25;--text:#e8eaf2;--muted:#9097a8;--line:#2a2e3b;--pri:#818cf8;--pri-t:#0f1117;--ok:#34d399;--bad:#f87171;--warn:#fbbf24;--code:#10131b;--shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.35)}}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--bg);color:var(--text);font:15px/1.7 Vazirmatn,Tahoma,"Segoe UI",system-ui,sans-serif}
.ltr{direction:ltr;text-align:left;unicode-bidi:plaintext}
.muted{color:var(--muted)}
.center{min-height:100vh;display:grid;place-items:center;padding:20px}
.login-card{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:12px;text-align:center}
.login-card h1{margin:0;font-size:20px}
.login-card p{margin:0 0 6px}
.logo{width:52px;height:52px;margin:0 auto;border-radius:14px;background:var(--pri);color:var(--pri-t);display:grid;place-items:center;font-size:26px;font-weight:700}
.logo.sm{width:34px;height:34px;border-radius:10px;font-size:18px;margin:0}
input,textarea{width:100%;background:var(--bg);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font:inherit;outline:none}
input:focus,textarea:focus{border-color:var(--pri);box-shadow:0 0 0 3px color-mix(in srgb,var(--pri) 25%,transparent)}
textarea{resize:vertical;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;line-height:1.5}
.err{color:var(--bad);min-height:1.2em;font-size:13px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:8px 14px;font:inherit;cursor:pointer;text-decoration:none;white-space:nowrap}
.btn:hover{border-color:var(--pri)}
.btn:disabled{opacity:.55;cursor:not-allowed}
.btn.primary{background:var(--pri);color:var(--pri-t);border-color:var(--pri);font-weight:600}
.btn.danger{color:var(--bad)}
.btn.small{padding:3px 10px;font-size:13px;border-radius:8px}
.btn.wide{width:100%}
.top{position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 20px;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px}
.row{display:flex;gap:8px;flex-wrap:wrap}
.wrap{max-width:900px;margin:0 auto;padding:20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px;box-shadow:var(--shadow)}
.stat b{display:block;font-size:24px;line-height:1.3}
.stat span{color:var(--muted);font-size:13px}
.sub{display:flex;gap:8px;align-items:center;margin-top:6px}
.sub code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:var(--code);border-radius:8px;padding:4px 8px;font-size:12px}
.bar{display:flex;justify-content:space-between;align-items:center;margin:6px 0 12px}
.bar h2{margin:0;font-size:17px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:14px;box-shadow:var(--shadow)}
.card.off{opacity:.62}
.card-head{display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap}
.title{display:flex;align-items:center;gap:10px;min-width:0}
.title strong{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{font-size:11px;font-weight:700;letter-spacing:.04em;padding:2px 8px;border-radius:999px;background:var(--code);color:var(--pri);border:1px solid var(--line)}
.actions{display:flex;gap:6px;flex-wrap:wrap}
.upstream{color:var(--muted);font-size:12px;margin:8px 0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.warn{color:var(--warn);font-size:12.5px;margin:2px 0}
.link{display:flex;align-items:center;gap:8px;margin-top:8px}
.tag{flex:none;width:78px;font-size:12px;color:var(--muted)}
.link code{flex:1;min-width:0;direction:ltr;text-align:left;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:var(--code);border-radius:8px;padding:5px 9px;font-size:12px}
.result{margin-top:10px;font-size:13px}
.result.ok{color:var(--ok)}
.result.bad{color:var(--bad)}
.empty{text-align:center;padding:50px 20px;color:var(--muted);border:2px dashed var(--line);border-radius:16px}
.backdrop{position:fixed;inset:0;background:rgba(0,0,0,.5);display:grid;place-items:center;padding:16px;z-index:20}
.modal{width:100%;max-width:560px;max-height:92vh;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:18px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:12px}
.modal-head{display:flex;justify-content:space-between;align-items:center}
.x{background:none;border:0;color:var(--muted);font-size:24px;cursor:pointer;line-height:1}
.field label{display:block;font-size:13px;color:var(--muted);margin-bottom:4px}
.hint{font-size:12.5px;color:var(--muted)}
.errlist{font-size:13px;color:var(--bad)}
.errlist div{margin-top:4px}
.toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:var(--text);color:var(--bg);padding:9px 18px;border-radius:999px;font-size:14px;z-index:50;transition:opacity .3s}
.toast.bad{background:var(--bad);color:#fff}
.toast.hide{opacity:0}
.ghost{position:fixed;opacity:0;top:0;left:0;width:1px;height:1px}
@media (max-width:560px){.wrap{padding:14px}.tag{width:62px}.top{padding:10px 14px}}
`;

const CLIENT_JS = String.raw`
(function () {
  'use strict';
  var root = document.getElementById('app');
  var BASE = root.getAttribute('data-base');
  var state = null;
  var checks = {};

  function add(el, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
  }
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v == null || v === false) return;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : v);
      });
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function fmtErr(e) { return e && e.message ? e.message : String(e); }

  function toast(msg, bad) {
    var t = h('div', { class: 'toast' + (bad ? ' bad' : ''), text: msg });
    document.body.appendChild(t);
    setTimeout(function () { t.classList.add('hide'); setTimeout(function () { t.remove(); }, 320); }, 2400);
  }

  function copy(value) {
    function fallback() {
      var ta = h('textarea', { class: 'ghost' });
      ta.value = value;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); toast('کپی شد'); } catch (e) { toast('کپی نشد', true); }
      ta.remove();
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(value).then(function () { toast('کپی شد'); }, fallback);
    } else { fallback(); }
  }

  function api(method, path, body) {
    var opt = { method: method, headers: { 'X-Requested-With': 'panel' }, credentials: 'same-origin' };
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    return fetch(BASE + '/api' + path, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 401 && path !== '/login') { state = null; renderLogin(); throw new Error('unauth'); }
        if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
        return j;
      });
    });
  }

  function modal(title, content) {
    var back = h('div', { class: 'backdrop' });
    function close() { back.remove(); }
    var box = h('div', { class: 'modal', role: 'dialog' },
      h('div', { class: 'modal-head' }, h('strong', { text: title }), h('button', { class: 'x', onclick: close, text: '×', 'aria-label': 'بستن' })),
      content);
    back.appendChild(box);
    back.addEventListener('mousedown', function (e) { if (e.target === back) close(); });
    document.body.appendChild(back);
    return { close: close };
  }

  /* ---------- login ---------- */
  function renderLogin(msg) {
    root.replaceChildren();
    var user = h('input', { type: 'text', class: 'ltr', autocomplete: 'username', required: true, placeholder: 'نام کاربری' });
    var pass = h('input', { type: 'password', class: 'ltr', autocomplete: 'current-password', required: true, placeholder: 'رمز عبور' });
    var err = h('div', { class: 'err', text: msg || '' });
    var btn = h('button', { class: 'btn primary wide', type: 'submit', text: 'ورود' });
    var form = h('form', {
      class: 'login-card',
      onsubmit: function (e) {
        e.preventDefault();
        btn.disabled = true;
        err.textContent = '';
        api('POST', '/login', { user: user.value, pass: pass.value })
          .then(load)
          .catch(function (x) { err.textContent = fmtErr(x); btn.disabled = false; });
      }
    },
      h('div', { class: 'logo', text: '⇄' }),
      h('h1', { text: 'Config Gateway' }),
      h('p', { class: 'muted', text: 'برای ادامه وارد شو' }),
      user, pass, err, btn);
    root.appendChild(h('div', { class: 'center' }, form));
    user.focus();
  }

  function logout() {
    api('POST', '/logout').then(function () { state = null; renderLogin(); });
  }

  /* ---------- dashboard ---------- */
  function load() {
    return api('GET', '/state').then(function (s) { state = s; renderDash(); });
  }

  function update(promise) {
    return promise.then(function (r) { state = r.state; renderDash(); return r; })
      .catch(function (e) { if (e.message !== 'unauth') toast(fmtErr(e), true); });
  }

  function linkRow(label, link) {
    return h('div', { class: 'link' },
      h('span', { class: 'tag', text: label }),
      h('code', { text: link, title: link }),
      h('button', { class: 'btn small', onclick: function () { copy(link); }, text: 'کپی' }));
  }

  function configCard(c) {
    var res = checks[c.id];
    var testBtn = h('button', { class: 'btn small', text: 'تست' });
    testBtn.addEventListener('click', function () {
      testBtn.disabled = true;
      testBtn.textContent = 'در حال تست…';
      api('POST', '/configs/' + c.id + '/check').then(function (r) {
        checks[c.id] = r;
        renderDash();
      }).catch(function (e) {
        if (e.message !== 'unauth') toast(fmtErr(e), true);
        testBtn.disabled = false;
        testBtn.textContent = 'تست';
      });
    });
    return h('article', { class: 'card' + (c.enabled ? '' : ' off') },
      h('div', { class: 'card-head' },
        h('div', { class: 'title' }, h('span', { class: 'badge', text: c.protocol.toUpperCase() }), h('strong', { text: c.name })),
        h('div', { class: 'actions' },
          testBtn,
          h('button', { class: 'btn small', text: c.enabled ? 'غیرفعال‌سازی' : 'فعال‌سازی', onclick: function () {
            update(api('PATCH', '/configs/' + c.id, { enabled: !c.enabled }));
          } }),
          h('button', { class: 'btn small', text: 'تغییر نام', onclick: function () {
            var n = prompt('نام جدید:', c.name);
            if (n && n.trim()) update(api('PATCH', '/configs/' + c.id, { name: n.trim() }));
          } }),
          h('button', { class: 'btn small danger', text: 'حذف', onclick: function () {
            if (confirm('«' + c.name + '» حذف شود؟')) { delete checks[c.id]; update(api('DELETE', '/configs/' + c.id)); }
          } }))),
      h('div', { class: 'upstream ltr', title: c.upstream, text: '→ ' + c.upstream }),
      c.warnings.map(function (w) { return h('div', { class: 'warn', text: '⚠ ' + w }); }),
      linkRow('TLS · 443', c.links.tls),
      linkRow('WS · 80', c.links.plain),
      res ? h('div', { class: 'result ' + (res.ok ? 'ok' : 'bad'), text: (res.ok ? '✓ ' : '✗ ') + res.message + ' — ' + res.ms + ' ms' }) : null);
  }

  function renderDash() {
    var cfgs = state.configs;
    var active = cfgs.filter(function (c) { return c.enabled; }).length;
    var list = cfgs.length
      ? cfgs.map(configCard)
      : h('div', { class: 'empty' }, 'هنوز کانفیگی اضافه نکرده‌ای. با دکمه «افزودن کانفیگ» شروع کن.');

    root.replaceChildren(
      h('header', { class: 'top' },
        h('div', { class: 'brand' }, h('div', { class: 'logo sm', text: '⇄' }), h('strong', { text: 'Config Gateway' })),
        h('div', { class: 'row' },
          h('button', { class: 'btn', text: 'تنظیمات', onclick: openSettings }),
          h('a', { class: 'btn', href: BASE + '/api/export', download: 'configs.txt', text: 'خروجی' }),
          h('button', { class: 'btn', text: 'خروج', onclick: logout }))),
      h('main', { class: 'wrap' },
        h('section', { class: 'stats' },
          h('div', { class: 'stat' }, h('b', { text: String(cfgs.length) }), h('span', { text: 'کانفیگ' })),
          h('div', { class: 'stat' }, h('b', { text: String(active) }), h('span', { text: 'فعال' })),
          h('div', { class: 'stat' }, h('span', { text: 'لینک اشتراک (همه‌ی کانفیگ‌های فعال)' }),
            h('div', { class: 'sub' }, h('code', { class: 'ltr', text: state.subUrl, title: state.subUrl }),
              h('button', { class: 'btn small', text: 'کپی', onclick: function () { copy(state.subUrl); } })))),
        h('div', { class: 'bar' }, h('h2', { text: 'کانفیگ‌ها' }),
          h('button', { class: 'btn primary', text: '+ افزودن کانفیگ', onclick: openAdd })),
        list));
  }

  /* ---------- add dialog ---------- */
  function openAdd() {
    var ta = h('textarea', { class: 'ltr', rows: '7', placeholder: 'vless://...\nvmess://...\ntrojan://...' });
    var errBox = h('div', { class: 'errlist' });
    var submit = h('button', { class: 'btn primary', text: 'افزودن' });
    var m = modal('افزودن کانفیگ', h('div', { class: 'field' },
      h('p', { class: 'hint', text: 'هر خط یک لینک. فقط vless / vmess / trojan با transport از نوع ws (با TLS یا بدون TLS) پشتیبانی می‌شود.' }),
      ta, errBox, h('div', { class: 'row' }, submit)));
    submit.addEventListener('click', function () {
      submit.disabled = true;
      errBox.replaceChildren();
      api('POST', '/configs', { text: ta.value }).then(function (r) {
        state = r.state;
        renderDash();
        if (r.added) toast(r.added + ' کانفیگ اضافه شد');
        if (r.errors.length) {
          ta.value = r.failed.join('\n');
          r.errors.forEach(function (x) {
            errBox.appendChild(h('div', {}, h('span', { class: 'ltr', text: x.line }), ' — ' + x.error));
          });
          submit.disabled = false;
        } else { m.close(); }
      }).catch(function (e) {
        if (e.message !== 'unauth') toast(fmtErr(e), true);
        submit.disabled = false;
      });
    });
    ta.focus();
  }

  /* ---------- settings dialog ---------- */
  function openSettings() {
    var host = h('input', { class: 'ltr', value: state.settings.publicHost, placeholder: location.hostname });
    host.value = state.settings.publicHost;
    var addr = h('input', { class: 'ltr', placeholder: 'خالی = همان دامنه' });
    addr.value = state.settings.address;
    var save = h('button', { class: 'btn primary', text: 'ذخیره' });
    var m = modal('تنظیمات', h('div', { class: 'field' },
      h('label', { text: 'دامنه‌ی عمومی (Host و SNI در لینک‌های ساخته‌شده)' }), host,
      h('p', { class: 'hint', text: 'اگر خالی باشد، همان دامنه‌ای که پنل را با آن باز کرده‌ای استفاده می‌شود.' }),
      h('label', { text: 'آدرس اتصال (مثلاً یک IP تمیز Cloudflare)' }), addr,
      h('p', { class: 'hint', text: 'در لینک‌ها به‌جای address گذاشته می‌شود؛ Host و SNI همچنان دامنه‌ی بالا می‌ماند.' }),
      h('div', { class: 'row' }, save,
        h('button', { class: 'btn danger', text: 'ساخت لینک اشتراک جدید', onclick: function () {
          if (confirm('لینک اشتراک قبلی از کار می‌افتد. ادامه؟')) { update(api('POST', '/settings/rotate')).then(function () { m.close(); toast('لینک اشتراک جدید ساخته شد'); }); }
        } }))));
    save.addEventListener('click', function () {
      update(api('PUT', '/settings', { publicHost: host.value, address: addr.value })).then(function (r) {
        if (r) { m.close(); toast('ذخیره شد'); }
      });
    });
  }

  load().catch(function (e) { if (e.message !== 'unauth') renderLogin(fmtErr(e)); });
})();
`;
