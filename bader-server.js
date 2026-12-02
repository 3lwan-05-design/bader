const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ================= CONFIG & SECURITY =================
const PORT = Number(process.env.PORT) || 3000;
const DEFAULT_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Bader@Admin2026!';
const TOKEN_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const DB_FILE = path.join(__dirname, 'bader-data.json');
const UPLOADS_DIR = path.join(__dirname, 'uploads');

if (process.env.NODE_ENV === 'production') {
  if (!process.env.JWT_SECRET) console.warn('[security] WARNING: JWT_SECRET not set — admin sessions reset on every restart.');
  if (!process.env.ADMIN_PASSWORD) console.warn('[security] WARNING: ADMIN_PASSWORD not set — default password in use. Change it immediately after first login.');
}

if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

function hashPassword(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }
function genSalt() { return crypto.randomBytes(16).toString('hex'); }

// ---- Security / audit logging (JSONL, one file per day, capped at 1MB) ----
const LOGS_DIR = path.join(__dirname, 'logs');
if (!fs.existsSync(LOGS_DIR)) fs.mkdirSync(LOGS_DIR, { recursive: true });
function securityLog(event, meta = {}) {
  try {
    const file = path.join(LOGS_DIR, 'security-' + new Date().toISOString().slice(0, 10) + '.log');
    if (fs.existsSync(file) && fs.statSync(file).size > 1024 * 1024) fs.writeFileSync(file, '');
    fs.appendFileSync(file, JSON.stringify({ t: new Date().toISOString(), event, ...meta }) + '\n');
  } catch { /* logging must never break requests */ }
}
// Never send internal error details (stack traces, paths, secrets) to clients.
function publicError(err, event) {
  securityLog(event || 'error', { msg: err && err.message ? String(err.message).slice(0, 300) : 'unknown' });
  return 'Invalid request';
}

const defaultDB = {
  settings: { adminSalt: null, adminPasswordHash: null },
  products: [
    { id:'p1', name:{en:'Oversized Essential Hoodie',fr:'Hoodie Oversize Essentiel',ar:'هودي أوفرسايز أساسي'}, category:'hoodies', price:349, stock:15, sizes:['S','M','L','XL'], image:'https://images.unsplash.com/photo-1556821840-3a63f95609a7?auto=format&fit=crop&w=700&q=80' },
    { id:'p2', name:{en:'Urban Streetwear Jacket',fr:'Veste Streetwear Urbaine',ar:'جاكيت ستريت وير عصري'}, category:'jackets', price:599, stock:8, sizes:['M','L','XL'], image:'https://images.unsplash.com/photo-1551028719-00167b16eac5?auto=format&fit=crop&w=700&q=80' },
    { id:'p3', name:{en:'Minimalist Heavy Tee',fr:'T-Shirt Épais Minimaliste',ar:'تيشيرت قطني فاخر'}, category:'tshirts', price:179, stock:25, sizes:['S','M'], image:'https://images.unsplash.com/photo-1521572163474-6864f9cf17ab?auto=format&fit=crop&w=700&q=80' },
    { id:'p4', name:{en:'Tailored Cargo Pants',fr:'Pantalon Cargo Ajusté',ar:'سروال كارغو أنيق'}, category:'pants', price:429, stock:12, sizes:['M','L','XL'], image:'https://images.unsplash.com/photo-1624378439575-d8705ad7ae80?auto=format&fit=crop&w=700&q=80' },
    { id:'p5', name:{en:'Classic Leather Sneakers',fr:'Baskets en Cuir Classiques',ar:'أحذية رياضية جلدية كلاسيكية'}, category:'shoes', price:499, stock:10, sizes:['M','L','XL'], image:'https://images.unsplash.com/photo-1542291026-7eec264c27ff?auto=format&fit=crop&w=700&q=80' },
    { id:'p6', name:{en:'Classic Reading Glasses',fr:'Lunettes de Lecture Classiques',ar:'نظارات قراءة كلاسيكية'}, category:'glasses', price:199, stock:15, sizes:['M'], image:'https://images.unsplash.com/photo-1574258495973-f010dfbb5371?auto=format&fit=crop&w=700&q=80' }
  ],
  orders: []
};

if (!fs.existsSync(DB_FILE)) {
  const salt = genSalt();
  defaultDB.settings.adminSalt = salt;
  defaultDB.settings.adminPasswordHash = hashPassword(DEFAULT_ADMIN_PASSWORD, salt);
  fs.writeFileSync(DB_FILE, JSON.stringify(defaultDB, null, 2), 'utf8');
}

function readDB() {
  try {
    const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!db.settings) db.settings = {};
    if (!db.settings.adminSalt) { db.settings.adminSalt = genSalt(); }
    if (!db.settings.adminPasswordHash) { db.settings.adminPasswordHash = hashPassword(DEFAULT_ADMIN_PASSWORD, db.settings.adminSalt); }
    if (!Number.isInteger(db.settings.sessionVersion) || db.settings.sessionVersion < 1) db.settings.sessionVersion = 1;
    if (!Array.isArray(db.products)) db.products = defaultDB.products.slice();
    db.products.forEach(p => { if (!Array.isArray(p.sizes) || !p.sizes.length) p.sizes = ['S','M','L','XL']; });
    if (!Array.isArray(db.orders)) db.orders = [];
    return db;
  } catch { return defaultDB; }
}
function writeDB(data) { fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8'); }

function verifyPassword(input, db) {
  if (typeof input !== 'string' || !db.settings.adminSalt) return false;
  const inputHash = hashPassword(input, db.settings.adminSalt);
  try { return crypto.timingSafeEqual(Buffer.from(inputHash, 'hex'), Buffer.from(db.settings.adminPasswordHash, 'hex')); }
  catch { return false; }
}

function createToken(payload, ttlMs = 4 * 60 * 60 * 1000) {
  const data = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + ttlMs })).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  return data + '.' + sig;
}
function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(data).digest('base64url');
  const sigBuf = Buffer.from(sig); const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch { return null; }
}

const rateBuckets = new Map();
function isRateLimited(key, maxReqs, windowMs) {
  const now = Date.now();
  // Prune expired buckets so the map can't grow without bound (memory exhaustion).
  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets) { if (now > v.resetAt) rateBuckets.delete(k); }
  }
  const entry = rateBuckets.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) { entry.count = 0; entry.resetAt = now + windowMs; }
  entry.count += 1;
  rateBuckets.set(key, entry);
  return entry.count > maxReqs;
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
    "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https: blob:; connect-src 'self'; " +
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
  // HSTS only makes sense when served over HTTPS (production / behind a TLS-terminating proxy).
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function sendJSON(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function readJsonBody(req, maxBytes = 5 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (Buffer.byteLength(raw) > maxBytes) { reject(new Error('Payload too large')); req.destroy(); }
    });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { reject(new Error('Invalid JSON')); }
    });
  });
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  });
  return out;
}

function getAdminSession(req) {
  const cookies = parseCookies(req);
  const payload = verifyToken(cookies.bader_admin_token);
  if (!payload || payload.role !== 'admin') return null;
  // Session version: bumping it on password change invalidates every outstanding token (global logout).
  const db = readDB();
  if (!payload.sv || payload.sv !== db.settings.sessionVersion) return null;
  return payload;
}

function originOk(req) {
  const origin = req.headers.origin || req.headers.referer;
  if (!origin) return true;
  try {
    const u = new URL(origin);
    return u.host === req.headers.host;
  } catch { return false; }
}

function saveUploadedImage(dataUrl) {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/')) return null;
  const match = dataUrl.match(/^data:image\/(png|jpe?g|webp|gif);base64,(.+)$/i);
  if (!match) return null;
  const ext = match[1].toLowerCase().replace('jpeg', 'jpg');
  const buf = Buffer.from(match[2], 'base64');
  if (buf.length > 3 * 1024 * 1024) return null;
  const magic = buf.slice(0, 4);
  const isPng = magic[0] === 0x89 && magic[1] === 0x50;
  const isJpg = magic[0] === 0xFF && magic[1] === 0xD8;
  const isWebp = buf.slice(0, 4).toString() === 'RIFF' && buf.slice(8, 12).toString() === 'WEBP';
  const isGif = buf.slice(0, 3).toString() === 'GIF';
  if (!isPng && !isJpg && !isWebp && !isGif) return null;
  const filename = 'img_' + Date.now() + '_' + crypto.randomBytes(4).toString('hex') + '.' + ext;
  fs.writeFileSync(path.join(UPLOADS_DIR, filename), buf);
  return '/uploads/' + filename;
}

const VALID_SIZES = ['S', 'M', 'L', 'XL'];

// ================= EMBEDDED FRONTEND =================
const HTML_CONTENT = `<!DOCTYPE html>
<html lang="en" dir="ltr" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <title>BADER — Modern Clothing Store</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M12 2 22 12 12 22 2 12z' fill='%23e0b36a'/%3E%3Cpath d='M12 7.2 16.8 12 12 16.8 7.2 12z' fill='%230c0c10'/%3E%3C/svg%3E" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700&family=Plus+Jakarta+Sans:wght@400;500;700;800&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="/style.css" />
</head>
<body>
  <div class="cursor-dot" id="cursorDot"></div>
  <div class="cursor-ring" id="cursorRing"></div>
  <header class="navbar">
    <div class="container nav-content">
      <div class="brand" id="brandLogo" title="BADER">
        <span class="brand-mark"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 22 12 12 22 2 12z"/><path d="M12 7.2 16.8 12 12 16.8 7.2 12z"/></svg></span>
        <span class="brand-text">BADER</span>
      </div>
      <div class="nav-actions">
        <div class="lang-switch">
          <button class="lang-btn active" data-lang="en">EN</button>
          <button class="lang-btn" data-lang="fr">FR</button>
          <button class="lang-btn" data-lang="ar">AR</button>
        </div>
        <button class="icon-btn" id="themeToggle" aria-label="Dark Mode"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg></button>
        <button class="cart-btn" id="openCartBtn">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/></svg>
          <span data-i18n="cart">Cart</span>
          <span class="badge" id="cartCount">0</span>
        </button>
      </div>
    </div>
  </header>
  <section class="hero">
    <canvas id="hero3d"></canvas>
    <div class="container hero-inner">
      <div class="hero-text">
        <span class="pill" data-i18n="heroBadge">NEW COLLECTION 2026</span>
        <h1 data-i18n="heroTitle">Elevate Your Everyday Style</h1>
        <p data-i18n="heroSubtitle">Crafted streetwear and luxury essentials designed for comfort, durability, and bold presence.</p>
        <a href="#catalog" class="btn-primary" data-i18n="shopNow"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>Shop Collection</a>
      </div>
    </div>
  </section>
  <main class="container section" id="catalog">
    <div class="section-header">
      <h2 data-i18n="ourCollection">Our Collection</h2>
      <div class="filters" id="categoryFilters">
        <button class="filter-btn active" data-cat="all" data-i18n="catAll"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>All</button>
        <button class="filter-btn" data-cat="hoodies" data-i18n="catHoodies"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8.5 3 5 4.5v6.2l2 .8V21h10v-9.5l2-.8V4.5L15.5 3A4.5 4.5 0 0 1 8.5 3z"/><path d="M9.5 9h5M10 3.5l.8 3M14 3.5l-.8 3"/></svg>Hoodies</button>
        <button class="filter-btn" data-cat="jackets" data-i18n="catJackets"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.5 3 5 5v6l2 1v9h10v-9l2-1V5l-4.5-2-2.5 3-2.5-3z"/><path d="M12 6v15"/></svg>Jackets</button>
        <button class="filter-btn" data-cat="tshirts" data-i18n="catTshirts"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.4 3.5 16 2a4 4 0 0 1-8 0L3.6 3.5a2 2 0 0 0-1.3 2.2l.6 3.5a1 1 0 0 0 1 .8H6v10a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V10h2.1a1 1 0 0 0 1-.8l.6-3.5a2 2 0 0 0-1.3-2.2z"/></svg>T-Shirts</button>
        <button class="filter-btn" data-cat="pants" data-i18n="catPants"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="3" width="10" height="3.5" rx="1"/><path d="M8 6.5 7 21h3.3l1.7-10.5L13.7 21H17l-1-14.5z"/></svg>Pants</button>
        <button class="filter-btn" data-cat="glasses" data-i18n="catGlasses"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="14" r="3.2"/><circle cx="18" cy="14" r="3.2"/><path d="M9.3 13.6c1-1 4.4-1 5.4 0M3.2 6.5l2.2 4.9M20.8 6.5l-2.2 4.9"/></svg>Glasses</button>
        <button class="filter-btn" data-cat="shoes" data-i18n="catShoes"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 16.8c0-1.6 1-2.6 2.6-3.1L10 11.8l2.6 1.7 3.9 1.1c2 .6 3.5 1.5 3.5 3v1.4H3v-2.2z"/><path d="M3 18.9h18M10.4 11.9l.7 2.6M13.4 13.7l.6 2.3"/></svg>Shoes</button>
      </div>
    </div>
    <div class="products-grid" id="productsGrid"></div>
  </main>
  <aside class="drawer" id="cartDrawer">
    <div class="drawer-header">
      <h3 data-i18n="yourCart">Your Cart</h3>
      <button class="close-btn" id="closeCartBtn">✕</button>
    </div>
    <div class="drawer-body" id="cartItems"></div>
    <div class="drawer-footer">
      <div class="total-row">
        <span data-i18n="total">Total</span>
        <strong id="cartTotal">0 MAD</strong>
      </div>
      <form id="checkoutForm" class="checkout-form">
        <input type="text" id="custName" required data-i18n-placeholder="fullName" placeholder="Full Name" />
        <input type="tel" id="custPhone" required data-i18n-placeholder="phone" placeholder="Phone Number" />
        <input type="text" id="custCity" required data-i18n-placeholder="city" placeholder="City" />
        <input type="text" id="custAddress" required data-i18n-placeholder="address" placeholder="Delivery Address" />
        <button type="submit" class="btn-primary full-w" data-i18n="placeOrder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>Confirm Order (COD)</button>
      </form>
    </div>
  </aside>
  <div class="modal-backdrop" id="adminModal">
    <div class="modal-card">
      <div class="modal-header">
        <h3><span class="brand-mark"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 22 12 12 22 2 12z"/><path d="M12 7.2 16.8 12 12 16.8 7.2 12z"/></svg></span> BADER — Admin Panel</h3>
        <button class="close-btn" id="closeAdminBtn">✕</button>
      </div>
      <div id="adminLoginView">
        <form id="adminLoginForm" class="stack-form">
          <p class="muted" data-i18n="adminAuthHint">Enter administrator password to access dashboard.</p>
          <input type="password" id="adminPasswordInput" required placeholder="Password" />
          <p class="error-msg" id="adminLoginError"></p>
          <button type="submit" class="btn-primary" data-i18n="login"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.5" r="1.4"/></svg>Sign In</button>
        </form>
      </div>
      <div id="adminDashboardView" class="hidden">
        <div class="admin-topbar">
          <div class="admin-tabs">
            <button class="tab-btn active" data-tab="productsTab" data-i18n="products"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8 12 3 3 8v8l9 5 9-5V8z"/><path d="m3 8 9 5 9-5M12 13v8"/></svg>Products</button>
            <button class="tab-btn" data-tab="ordersTab" data-i18n="orders"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 4H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-2"/><rect x="9" y="2.5" width="6" height="4" rx="1"/><path d="M9 11h6M9 15h6"/></svg>Orders</button>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn-outline" id="changePwdBtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px;"><circle cx="7" cy="17" r="4"/><path d="M10.5 13.5L21 3"/><path d="M18 6l3 3"/></svg>Change Password</button>
            <button class="btn-outline" id="adminLogoutBtn" data-i18n="logout"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>Logout</button>
          </div>
        </div>
        <div id="changePwdBox" class="hidden" style="margin-bottom:20px;">
          <div style="background:var(--bg);border:1px solid var(--border);border-radius:16px;padding:20px;max-width:420px;">
            <h4 style="margin-bottom:12px;">Change Admin Password</h4>
            <div class="stack-form">
              <input type="password" id="cpCurrent" placeholder="Current password" />
              <input type="password" id="cpNew" placeholder="New password (min 8 chars)" />
              <input type="password" id="cpConfirm" placeholder="Confirm new password" />
              <div style="display:flex;gap:8px;">
                <button class="btn-primary" id="cpSaveBtn">Save</button>
                <button class="btn-outline" id="cpCancelBtn">Cancel</button>
              </div>
              <p class="error-msg" id="cpError"></p>
            </div>
          </div>
        </div>
        <div id="editProductBox" class="hidden" style="margin-bottom:20px;">
          <div style="background:var(--bg);border:1px solid var(--border);border-radius:16px;padding:20px;">
            <h4 style="margin-bottom:12px;">Edit Product <span style="background:var(--accent);color:#111;padding:2px 8px;border-radius:6px;font-size:.75rem;font-weight:700;" id="editProdId"></span></h4>
            <form id="editProductForm" class="grid-form">
              <input type="text" id="editNameEn" required placeholder="Name (English)" />
              <input type="text" id="editNameFr" required placeholder="Nom (Français)" />
              <input type="text" id="editNameAr" required placeholder="الاسم (بالعربية)" />
              <select id="editCategory">
                <option value="hoodies">Hoodies</option>
                <option value="jackets">Jackets</option>
                <option value="tshirts">T-Shirts</option>
                <option value="pants">Pants</option>
              <option value="glasses">Glasses</option>
              <option value="shoes">Shoes</option>
              </select>
              <input type="number" id="editPrice" required min="1" placeholder="Price (MAD)" />
              <input type="number" id="editStock" required min="0" placeholder="Stock" />
              <div class="span-2">
                <label style="font-weight:600;margin-bottom:6px;display:block;">Available Sizes:</label>
                <div style="display:flex;gap:12px;flex-wrap:wrap;margin:8px 0;">
                  <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="S" class="edit-size-cb" /> S</label>
                  <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="M" class="edit-size-cb" /> M</label>
                  <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="L" class="edit-size-cb" /> L</label>
                  <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="XL" class="edit-size-cb" /> XL</label>
                </div>
              </div>
              <div class="span-2" style="border:2px dashed var(--border);border-radius:12px;padding:16px;text-align:center;background:var(--bg);">
                <button type="button" class="btn-outline" id="editChooseImgBtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px;"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>Choose New Image (optional)</button>
                <input type="file" id="editImageFile" accept="image/*" hidden />
                <img id="editImgPreview" style="max-width:100%;max-height:180px;border-radius:10px;margin-top:10px;display:none;" alt="Preview" />
              </div>
              <div style="display:flex;gap:8px;" class="span-2">
                <button type="submit" class="btn-primary">Save Changes</button>
                <button type="button" class="btn-outline" id="editCancelBtn">Cancel</button>
              </div>
            </form>
          </div>
        </div>
        <div id="productsTab" class="tab-content">
          <form id="addProductForm" class="grid-form">
            <input type="text" id="prodNameEn" required placeholder="Name (English)" />
            <input type="text" id="prodNameFr" required placeholder="Nom (Français)" />
            <input type="text" id="prodNameAr" required placeholder="الاسم (بالعربية)" />
            <select id="prodCategory">
              <option value="hoodies">Hoodies</option>
              <option value="jackets">Jackets</option>
              <option value="tshirts">T-Shirts</option>
              <option value="pants">Pants</option>
              <option value="glasses">Glasses</option>
              <option value="shoes">Shoes</option>
            </select>
            <input type="number" id="prodPrice" required min="1" placeholder="Price (MAD)" />
            <input type="number" id="prodStock" required min="0" placeholder="Stock" />
            <div class="span-2">
              <label style="font-weight:600;margin-bottom:6px;display:block;">Available Sizes (choose the ones you have):</label>
              <div style="display:flex;gap:12px;flex-wrap:wrap;margin:8px 0;">
                <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="S" class="add-size-cb" checked /> S</label>
                <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="M" class="add-size-cb" checked /> M</label>
                <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="L" class="add-size-cb" /> L</label>
                <label style="display:flex;align-items:center;gap:6px;font-weight:600;"><input type="checkbox" value="XL" class="add-size-cb" /> XL</label>
              </div>
            </div>
            <div class="span-2" style="border:2px dashed var(--border);border-radius:12px;padding:16px;text-align:center;background:var(--bg);">
              <button type="button" class="btn-outline" id="chooseImgBtn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px;"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>Choose Image from Gallery</button>
              <input type="file" id="prodImageFile" accept="image/*" hidden />
              <p class="muted" style="margin-top:8px;font-size:.85rem;">Max 3MB. Image resized automatically. No URL needed.</p>
              <img id="imgPreview" style="max-width:100%;max-height:180px;border-radius:10px;margin-top:10px;display:none;" alt="Preview" />
            </div>
            <button type="submit" class="btn-primary span-2" data-i18n="addProduct"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>Add Product</button>
          </form>
          <div id="adminProductsList" class="admin-list"></div>
        </div>
        <div id="ordersTab" class="tab-content hidden">
          <div id="adminOrdersList" class="admin-list"></div>
        </div>
      </div>
    </div>
  </div>
  <div class="toast" id="toast"></div>
  <footer class="footer">
    <p><span class="brand-mark"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 22 12 12 22 2 12z"/><path d="M12 7.2 16.8 12 12 16.8 7.2 12z"/></svg></span> © 2026 <strong>BADER</strong>. <span data-i18n="rights">All rights reserved.</span></p>
  </footer>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
  <script src="/app.js"></script>
</body>
</html>`;

const CSS_CONTENT = `
:root { --bg:#f0ece8; --surface:#f8f5f1; --text:#1a1a1a; --muted:#666360; --border:#ddd8d2; --accent:#C82E2B; --accent-dark:#6E1818; --shadow:0 12px 32px rgba(0,0,0,.10); }
[data-theme="dark"] { --bg:#0c0c10; --surface:#16161d; --text:#f3f3f7; --muted:#9b9ba8; --border:#262632; --accent:#e0b36a; --accent-dark:#c99749; --shadow:0 12px 32px rgba(0,0,0,.45); }
* { box-sizing:border-box; margin:0; padding:0; }
html { scroll-behavior:smooth; }
*, *:focus, *:focus-visible, *:active { outline: none !important; box-shadow: none !important; }
*:focus-visible { outline: 2px solid var(--accent) !important; outline-offset: 2px; }
body { -webkit-tap-highlight-color: transparent; font-family:'Plus Jakarta Sans','Cairo',sans-serif; background:var(--bg); color:var(--text); transition:background-color .3s ease,color .3s ease; overflow-x:hidden; }
button::-moz-focus-inner, input::-moz-focus-inner { border: 0; padding: 0; }
::selection { background: transparent; color: inherit; }
::-moz-selection { background: transparent; color: inherit; }
[dir="rtl"] body { font-family:'Cairo','Plus Jakarta Sans',sans-serif; }
.cursor-dot,.cursor-ring { position:fixed; top:0; left:0; pointer-events:none; z-index:9999; border-radius:50%; transform:translate(-50%,-50%); }
.cursor-dot { width:7px; height:7px; background:var(--accent); }
.cursor-ring { width:36px; height:36px; border:2px solid var(--accent); transition:width .2s ease,height .2s ease,background-color .2s ease; }
.cursor-ring.hovered { width:56px; height:56px; background:rgba(212,163,89,.14); }
@media (pointer:coarse){ .cursor-dot,.cursor-ring{display:none;} }
.container { width:min(1280px,94%); margin:0 auto; }
.navbar { position:sticky; top:0; z-index:100; backdrop-filter:blur(14px); background:rgba(240,236,232,.85); border-bottom:1px solid var(--border); }
[data-theme="dark"] .navbar { background:rgba(12,12,16,.78); }
.nav-content { height:72px; display:flex; align-items:center; justify-content:space-between; gap:12px; }
.brand { display:flex; align-items:center; gap:8px; font-size:1.45rem; font-weight:800; letter-spacing:3px; cursor:pointer; user-select:none; }
.brand-mark { color:var(--accent); display:inline-flex; vertical-align:middle; transition:transform .45s ease; }
.brand:hover .brand-mark { transform:rotate(180deg); }
.brand-mark svg { flex:none; }
.nav-actions { display:flex; align-items:center; gap:12px; }
.lang-switch { display:flex; background:var(--surface); border:1px solid var(--border); border-radius:999px; padding:3px; }
.lang-btn { border:none; background:transparent; color:var(--muted); padding:5px 10px; border-radius:999px; font-size:.78rem; font-weight:700; cursor:pointer; }
.lang-btn.active { background:var(--accent); color:#111; }
.icon-btn,.cart-btn { border:1px solid var(--border); background:var(--surface); color:var(--text); padding:8px 14px; border-radius:999px; cursor:pointer; display:flex; align-items:center; gap:7px; font-weight:600; }
.badge { background:var(--accent); color:#111; font-size:.75rem; font-weight:800; padding:2px 7px; border-radius:999px; }
.hero { position:relative; min-height:78vh; display:flex; align-items:center; overflow:hidden; border-bottom:1px solid var(--border); background:linear-gradient(180deg,#e0dbd5 0%,var(--bg) 100%); }
[data-theme="dark"] .hero { background:var(--bg); }
#hero3d { position:absolute; inset:0; width:100%; height:100%; z-index:0; }
.hero-inner { position:relative; z-index:2; pointer-events:none; width:100%; }
.hero-text { max-width:560px; pointer-events:auto; }
.pill { display:inline-block; padding:6px 14px; border-radius:999px; background:rgba(212,163,89,.16); color:var(--accent); font-size:.78rem; font-weight:700; letter-spacing:1.5px; margin-bottom:18px; }
.hero h1 { font-size:clamp(2.2rem,5vw,3.8rem); line-height:1.1; margin-bottom:16px; }
.hero p { color:var(--muted); font-size:1.05rem; line-height:1.6; margin-bottom:28px; }
.btn-primary { display:inline-flex; align-items:center; justify-content:center; gap:8px; background:var(--accent); color:#111; border:none; padding:13px 26px; border-radius:12px; font-weight:700; text-decoration:none; cursor:pointer; transition:transform .2s ease,background .2s ease; }
.btn-primary:hover { background:var(--accent-dark); transform:translateY(-2px); }
.btn-primary svg { flex:none; }
.btn-outline { background:transparent; border:1px solid var(--border); color:var(--text); padding:8px 16px; border-radius:10px; cursor:pointer; }
.full-w { width:100%; }
.section { padding:64px 0; }
.section-header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:18px; margin-bottom:32px; }
.filters { display:flex; flex-wrap:wrap; gap:8px; }
.filter-btn { border:1px solid var(--border); background:var(--surface); color:var(--text); padding:8px 16px; border-radius:999px; cursor:pointer; font-weight:600; display:inline-flex; align-items:center; gap:7px; transition:transform .2s ease,border-color .2s ease; }
.filter-btn:hover { transform:translateY(-2px); border-color:var(--accent); }
.filter-btn svg { flex:none; opacity:.8; transition:transform .25s ease; }
.filter-btn:hover svg { transform:scale(1.2) rotate(-6deg); }
.filter-btn.active svg { opacity:1; }
.filter-btn.active { background:var(--text); color:var(--bg); border-color:var(--text); }
.empty-cart-ic { display:flex; justify-content:center; margin-bottom:8px; color:var(--muted); opacity:.6; }
.tab-btn { display:inline-flex; align-items:center; gap:7px; }
.tab-btn svg { flex:none; }
.products-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(260px,1fr)); gap:24px; perspective:1000px; }
.product-card { background:var(--surface); border:1px solid var(--border); border-radius:18px; overflow:hidden; box-shadow:var(--shadow); transition:transform .18s ease-out; transform-style:preserve-3d; }
.product-img { width:100%; height:290px; object-fit:cover; display:block; }
.product-info { padding:18px; }
.product-title { font-size:1.05rem; font-weight:700; margin-bottom:6px; }
.size-chips { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }
.size-chip { border:1px solid var(--border); background:var(--bg); color:var(--text); padding:4px 10px; border-radius:999px; font-size:.78rem; font-weight:700; }
.product-meta { display:flex; justify-content:space-between; align-items:center; margin-bottom:14px; }
.price { color:var(--accent); font-weight:800; font-size:1.1rem; }
.stock-tag { font-size:.78rem; color:var(--muted); }
.product-controls { display:flex; gap:8px; }
.size-select { background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:10px; padding:8px; }
.drawer { position:fixed; top:0; right:-440px; width:min(440px,100%); height:100vh; background:var(--surface); border-left:1px solid var(--border); z-index:300; display:flex; flex-direction:column; transition:right .3s ease; box-shadow:var(--shadow); }
.drawer.open { right:0; }
.drawer-header,.modal-header { padding:18px 20px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; }
.close-btn { background:transparent; border:none; color:var(--text); font-size:1.25rem; cursor:pointer; }
.drawer-body { flex:1; overflow-y:auto; padding:16px 20px; }
.cart-item { display:flex; flex-direction:column; gap:8px; padding:12px 0; border-bottom:1px solid var(--border); }
.cart-item-row { display:flex; justify-content:space-between; align-items:center; gap:10px; }
.drawer-footer { padding:16px 20px; border-top:1px solid var(--border); }
.total-row { display:flex; justify-content:space-between; margin-bottom:14px; font-size:1.1rem; }
.checkout-form,.stack-form { display:flex; flex-direction:column; gap:10px; }
input,select { padding:11px 12px; border-radius:10px; border:1px solid var(--border); background:var(--bg); color:var(--text); font-family:inherit; }
.modal-backdrop { position:fixed; inset:0; background:rgba(0,0,0,.6); backdrop-filter:blur(6px); z-index:400; display:none; align-items:center; justify-content:center; padding:16px; }
.modal-backdrop.open { display:flex; }
.modal-card { background:var(--surface); border:1px solid var(--border); border-radius:20px; width:min(760px,100%); max-height:90vh; overflow-y:auto; padding-bottom:20px; }
#adminLoginView,#adminDashboardView { padding:20px; }
.hidden { display:none !important; }
.admin-topbar { display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; flex-wrap:wrap; gap:10px; }
.admin-tabs { display:flex; gap:8px; }
.tab-btn { padding:8px 16px; border-radius:10px; border:1px solid var(--border); background:var(--bg); color:var(--text); cursor:pointer; }
.tab-btn.active { background:var(--accent); color:#111; font-weight:700; }
.grid-form { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:24px; }
.span-2 { grid-column:span 2; }
.admin-list { display:flex; flex-direction:column; gap:10px; }
.admin-row { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; padding:12px; border:1px solid var(--border); border-radius:12px; background:var(--bg); }
.error-msg { color:#e5484d; font-size:.9rem; }
.muted { color:var(--muted); }
.toast { position:fixed; bottom:24px; left:50%; transform:translateX(-50%) translateY(80px); background:var(--text); color:var(--bg); padding:12px 22px; border-radius:999px; font-weight:600; z-index:500; opacity:0; transition:transform .25s ease,opacity .25s ease; }
.toast.show { transform:translateX(-50%) translateY(0); opacity:1; }
.footer { text-align:center; padding:28px; border-top:1px solid var(--border); color:var(--muted); }
@media (max-width:768px){ .products-grid{grid-template-columns:repeat(auto-fill,minmax(160px,1fr));} .product-img{height:200px;} .grid-form{grid-template-columns:1fr;} .span-2{grid-column:span 1;} }
`;

// ================= JS (embedded) =================
const JS_CONTENT = `
var i18n = {
  en: { cart:'Cart', heroBadge:'NEW COLLECTION 2026', heroTitle:'Elevate Your Everyday Style', heroSubtitle:'Crafted streetwear and luxury essentials designed for comfort, durability, and bold presence.', shopNow:'Shop Collection', ourCollection:'Our Collection', catAll:'All', catHoodies:'Hoodies', catJackets:'Jackets', catTshirts:'T-Shirts', catPants:'Pants', catGlasses:'Glasses', catShoes:'Shoes', addToCart:'Add to Cart', outOfStock:'Out of Stock', stock:'In stock', yourCart:'Your Cart', total:'Total', fullName:'Full Name', phone:'Phone Number', city:'City', address:'Delivery Address', placeOrder:'Confirm Order (COD)', emptyCart:'Your cart is empty.', addedToast:'Added to cart', orderSuccess:'Order placed successfully! ID: ', adminAuthHint:'Enter administrator password to access dashboard.', login:'Sign In', products:'Products', orders:'Orders', logout:'Logout', addProduct:'Add Product', delete:'Delete', edit:'Edit', save:'Save Changes', cancel:'Cancel', rights:'All rights reserved.', chooseImage:'Choose Image from Gallery', changePwd:'Change Password', currentPwd:'Current password', newPwd:'New password (min 8)', confirmPwd:'Confirm new password', pwdChanged:'Password changed successfully', pwdMismatch:'Passwords do not match', pwdWrong:'Current password is wrong', pwdShort:'Password too short', sizes:'Available sizes', qty:'Qty', size:'Size' },
  fr: { cart:'Panier', heroBadge:'NOUVELLE COLLECTION 2026', heroTitle:'Sublimez Votre Style Quotidien', heroSubtitle:'Streetwear raffiné et essentiels luxueux conçus pour le confort, la durabilité et l’élégance.', shopNow:'Voir la Collection', ourCollection:'Notre Collection', catAll:'Tout', catHoodies:'Hoodies', catJackets:'Vestes', catTshirts:'T-Shirts', catPants:'Pantalons', catGlasses:'Lunettes', catShoes:'Chaussures', addToCart:'Ajouter au panier', outOfStock:'Rupture de stock', stock:'En stock', yourCart:'Votre Panier', total:'Total', fullName:'Nom Complet', phone:'Téléphone', city:'Ville', address:'Adresse de livraison', placeOrder:'Confirmer la commande', emptyCart:'Votre panier est vide.', addedToast:'Ajouté au panier', orderSuccess:'Commande confirmée ! Réf : ', adminAuthHint:'Entrez le mot de passe administrateur.', login:'Connexion', products:'Produits', orders:'Commandes', logout:'Déconnexion', addProduct:'Ajouter Produit', delete:'Supprimer', edit:'Modifier', save:'Enregistrer', cancel:'Annuler', rights:'Tous droits réservés.', chooseImage:'Choisir une image', changePwd:'Changer le mot de passe', currentPwd:'Mot de passe actuel', newPwd:'Nouveau mot de passe (min 8)', confirmPwd:'Confirmer le mot de passe', pwdChanged:'Mot de passe modifié', pwdMismatch:'Les mots de passe ne correspondent pas', pwdWrong:'Mot de passe actuel incorrect', pwdShort:'Mot de passe trop court', sizes:'Tailles disponibles', qty:'Qté', size:'Taille' },
  ar: { cart:'السلة', heroBadge:'تشكيلة جديدة 2026', heroTitle:'ارتقِ بأناقتك اليومية', heroSubtitle:'ملابس عصرية بتصاميم فاخرة وجودة عالية تمنحك الراحة والتميز في كل مناسبة.', shopNow:'تسوق الآن', ourCollection:'تشكيلتنا', catAll:'الكل', catHoodies:'هوديز', catJackets:'جاكيتات', catTshirts:'تيشيرتات', catPants:'سراويل', catGlasses:'نظارات', catShoes:'أحذية', addToCart:'أضف للسلة', outOfStock:'نفدت الكمية', stock:'متوفر', yourCart:'سلة المشتريات', total:'المجموع', fullName:'الاسم الكامل', phone:'رقم الهاتف', city:'المدينة', address:'عنوان التوصيل', placeOrder:'تأكيد الطلب (الدفع عند الاستلام)', emptyCart:'السلة فارغة حالياً.', addedToast:'تمت الإضافة إلى السلة', orderSuccess:'تم تسجيل طلبك بنجاح! رقم الطلب: ', adminAuthHint:'أدخل كلمة مرور المدير للوصول إلى لوحة التحكم.', login:'تسجيل الدخول', products:'المنتجات', orders:'الطلبات', logout:'تسجيل الخروج', addProduct:'إضافة منتج', delete:'حذف', edit:'تعديل', save:'حفظ التغييرات', cancel:'إلغاء', rights:'جميع الحقوق محفوظة.', chooseImage:'اختر صورة من المعرض', changePwd:'تغيير كلمة المرور', currentPwd:'كلمة المرور الحالية', newPwd:'كلمة المرور الجديدة (8 أحرف min)', confirmPwd:'تأكيد كلمة المرور', pwdChanged:'تم تغيير كلمة المرور', pwdMismatch:'كلمات المرور غير متطابقة', pwdWrong:'كلمة المرور الحالية خاطئة', pwdShort:'كلمة المرور قصيرة جداً', sizes:'المقاسات المتوفرة', qty:'الكمية', size:'المقاس' }
};

var currentLang = localStorage.getItem('bader_lang') || 'en';
var currentCategory = 'all';
var products = [];
var cart = [];
var currentImageData = null;
var editingProductId = null;
var editImageData = null;
var ADMIN_PHONE = '212690401319';

function escapeHTML(str){ return String(str).replace(/[&<>"']/g, function(m){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]; }); }
function showToast(msg){ var t=document.getElementById('toast'); t.textContent=msg; t.classList.add('show'); setTimeout(function(){t.classList.remove('show');},2800); }
function saveCart(){ localStorage.setItem('bader_cart', JSON.stringify(cart)); renderCart(); }

// Custom Cursor
(function(){
  var dot=document.getElementById('cursorDot'), ring=document.getElementById('cursorRing');
  if(!dot||!ring) return;
  var mx=innerWidth/2, my=innerHeight/2, rx=mx, ry=my;
  addEventListener('mousemove', function(e){ mx=e.clientX; my=e.clientY; dot.style.left=mx+'px'; dot.style.top=my+'px'; });
  function anim(){ rx+=(mx-rx)*.16; ry+=(my-ry)*.16; ring.style.left=rx+'px'; ring.style.top=ry+'px'; requestAnimationFrame(anim); }
  anim();
  document.addEventListener('mouseover', function(e){
    if(e.target.closest('a,button,select,input,.brand,.product-card')) ring.classList.add('hovered');
    else ring.classList.remove('hovered');
  });
})();

// 3D Hero
(function(){
  var canvas=document.getElementById('hero3d');
  if(!canvas||!window.THREE) return;
  var scene=new THREE.Scene();
  var camera=new THREE.PerspectiveCamera(50, canvas.clientWidth/canvas.clientHeight, .1, 100);
  camera.position.z=6;
  var renderer=new THREE.WebGLRenderer({canvas:canvas, alpha:true, antialias:true});
  renderer.setPixelRatio(Math.min(devicePixelRatio,2));
  renderer.setSize(canvas.clientWidth, canvas.clientHeight);
  var accentHex = document.documentElement.getAttribute('data-theme') === 'dark' ? 0xe0b36a : 0xC82E2B;
  var mesh=new THREE.Mesh(new THREE.TorusKnotGeometry(1.35,.38,140,24), new THREE.MeshStandardMaterial({color:accentHex, metalness:.78, roughness:.22}));
  mesh.position.x=1.6; scene.add(mesh);
  window.heroMesh = mesh;
  var cage=new THREE.Mesh(new THREE.IcosahedronGeometry(2.3,1), new THREE.MeshBasicMaterial({color:accentHex, wireframe:true, transparent:true, opacity:.14}));
  cage.position.x=1.6; scene.add(cage);
  window.heroCage = cage;
  var l1=new THREE.DirectionalLight(0xffffff,1.4); l1.position.set(4,5,5); scene.add(l1);
  var l2=new THREE.PointLight(accentHex,1.6); l2.position.set(-4,-3,3); scene.add(l2);
  window.heroLight2 = l2;
  scene.add(new THREE.AmbientLight(0xffffff,.5));
  var tx=0,ty=0;
  addEventListener('mousemove', function(e){ tx=(e.clientX/innerWidth-.5)*.8; ty=(e.clientY/innerHeight-.5)*.8; });
  function resize(){
    if(!canvas.parentElement) return;
    var w=canvas.parentElement.clientWidth, h=canvas.parentElement.clientHeight;
    camera.aspect=w/h; camera.updateProjectionMatrix(); renderer.setSize(w,h);
    mesh.position.x = w<768?0:1.7; cage.position.x=mesh.position.x;
  }
  addEventListener('resize', resize); resize();
  function anim(){
    requestAnimationFrame(anim);
    mesh.rotation.x += .005 + (ty-mesh.rotation.x)*.02;
    mesh.rotation.y += .008 + (tx-mesh.rotation.y)*.02;
    cage.rotation.y -= .003; cage.rotation.x += .002;
    renderer.render(scene,camera);
  }
  anim();
})();

// Dark Mode
var themeToggle=document.getElementById('themeToggle');
function applyTheme(t){
  document.documentElement.setAttribute('data-theme', t);
  localStorage.setItem('bader_theme2', t);
  themeToggle.innerHTML = t==='dark'
    ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>'
    : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
  var hx = t === 'dark' ? 0xe0b36a : 0xC82E2B;
  if (window.heroMesh) window.heroMesh.material.color.setHex(hx);
  if (window.heroCage) window.heroCage.material.color.setHex(hx);
  if (window.heroLight2) window.heroLight2.color.setHex(hx);
}
applyTheme(localStorage.getItem('bader_theme2') || 'dark');
themeToggle.addEventListener('click', function(){
  var next = document.documentElement.getAttribute('data-theme')==='dark' ? 'light' : 'dark';
  applyTheme(next);
});

// Languages
function applyLanguage(lang){
  currentLang = lang;
  localStorage.setItem('bader_lang', lang);
  document.documentElement.lang = lang;
  document.documentElement.dir = lang==='ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('.lang-btn').forEach(function(b){ b.classList.toggle('active', b.dataset.lang===lang); });
  var dict = i18n[lang];
  document.querySelectorAll('[data-i18n]').forEach(function(el){ var t=dict[el.dataset.i18n]; if(!t) return; var sv=el.querySelector('svg'); if(sv) el.innerHTML = sv.outerHTML + escapeHTML(t); else el.textContent = t; });
  document.querySelectorAll('[data-i18n-placeholder]').forEach(function(el){ if(dict[el.dataset.i18nPlaceholder]) el.placeholder = dict[el.dataset.i18nPlaceholder]; });
  var cib = document.getElementById('chooseImgBtn'); if(cib) cib.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px;"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>' + dict.chooseImage;
  renderProducts(); renderCart();
}
document.querySelectorAll('.lang-btn').forEach(function(b){ b.addEventListener('click', function(){ applyLanguage(b.dataset.lang); }); });

// Products
function fetchProducts(){
  return fetch('/api/products').then(function(r){ return r.json(); }).then(function(data){ products=data; renderProducts(); });
}
function renderProducts(){
  var grid = document.getElementById('productsGrid');
  var dict = i18n[currentLang];
  var filtered = currentCategory==='all' ? products : products.filter(function(p){ return p.category===currentCategory; });
  var IC_CART = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="20" r="1.5"/><circle cx="18" cy="20" r="1.5"/><path d="M2 3h3l2.5 12.5a1.6 1.6 0 0 0 1.6 1.3h8.4a1.6 1.6 0 0 0 1.6-1.3L21 7H6"/></svg>';
  var IC_BAN = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/></svg>';
  grid.innerHTML = filtered.map(function(p){
    var title = escapeHTML(p.name[currentLang] || p.name.en);
    var disabled = p.stock<=0 ? 'disabled' : '';
    var btnText = p.stock<=0 ? dict.outOfStock : dict.addToCart;
    var sizes = (p.sizes && p.sizes.length) ? p.sizes : ['S','M','L','XL'];
    var sizeOpts = sizes.map(function(s){ return '<option value="'+s+'">'+s+'</option>'; }).join('');
    var chips = sizes.map(function(s){ return '<span style="border:1px solid var(--border);background:var(--bg);color:var(--text);padding:4px 10px;border-radius:999px;font-size:.78rem;font-weight:700;">'+s+'</span>'; }).join('');
    var imgSrc = (p.image && p.image.startsWith('/uploads/')) ? p.image : escapeHTML(p.image);
    return '<article class="product-card" data-id="' + escapeHTML(p.id) + '">' +
      '<img class="product-img" src="' + imgSrc + '" alt="' + title + '" loading="lazy" />' +
      '<div class="product-info">' +
      '<h3 class="product-title">' + title + '</h3>' +
      '<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">' + chips + '</div>' +
      '<div class="product-meta"><span class="price">' + p.price + ' MAD</span><span class="stock-tag">' + dict.stock + ': ' + p.stock + '</span></div>' +
      '<div class="product-controls"><select class="size-select">' + sizeOpts + '</select><button class="btn-primary full-w add-cart-btn" ' + disabled + '>' + (disabled ? IC_BAN : IC_CART) + btnText + '</button></div>' +
      '</div></article>';
  }).join('');
  grid.querySelectorAll('.product-card').forEach(function(card){
    card.addEventListener('mousemove', function(e){
      var r=card.getBoundingClientRect();
      var x=(e.clientX-r.left)/r.width-.5;
      var y=(e.clientY-r.top)/r.height-.5;
      card.style.transform='rotateY('+(x*10)+'deg) rotateX('+(-y*10)+'deg) translateY(-4px)';
    });
    card.addEventListener('mouseleave', function(){ card.style.transform=''; });
  });
}
document.getElementById('categoryFilters').addEventListener('click', function(e){
  var btn=e.target.closest('.filter-btn');
  if(!btn) return;
  document.querySelectorAll('.filter-btn').forEach(function(b){ b.classList.remove('active'); });
  btn.classList.add('active');
  currentCategory = btn.dataset.cat;
  renderProducts();
});

// Cart
document.getElementById('productsGrid').addEventListener('click', function(e){
  var btn=e.target.closest('.add-cart-btn');
  if(!btn) return;
  var card=btn.closest('.product-card');
  var id=card.dataset.id;
  var size=card.querySelector('.size-select').value;
  var prod=products.find(function(p){ return p.id===id; });
  if(!prod || prod.stock<=0) return;
  var ex=cart.find(function(c){ return c.id===id && c.size===size; });
  if(ex){ if(ex.qty < prod.stock) ex.qty+=1; }
  else { cart.push({id:id, size:size, qty:1}); }
  saveCart();
  showToast(i18n[currentLang].addedToast);
});
function saveCart(){ localStorage.setItem('bader_cart', JSON.stringify(cart)); renderCart(); }
function renderCart(){
  var container=document.getElementById('cartItems');
  var countEl=document.getElementById('cartCount');
  var totalEl=document.getElementById('cartTotal');
  var dict=i18n[currentLang];
  countEl.textContent = cart.reduce(function(a,i){ return a+i.qty; },0);
  if(cart.length===0){ container.innerHTML='<div class="empty-cart-ic"><svg width="42" height="42" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="20" r="1.5"/><circle cx="18" cy="20" r="1.5"/><path d="M2 3h3l2.5 12.5a1.6 1.6 0 0 0 1.6 1.3h8.4a1.6 1.6 0 0 0 1.6-1.3L21 7H6"/></svg></div><p class="muted" style="text-align:center;">'+dict.emptyCart+'</p>'; totalEl.textContent='0 MAD'; return; }
  var total=0;
  container.innerHTML = cart.map(function(item,idx){
    var prod=products.find(function(p){ return p.id===item.id; });
    if(!prod) return '';
    total += prod.price*item.qty;
    var title=escapeHTML(prod.name[currentLang]||prod.name.en);
    var sizes = (prod.sizes && prod.sizes.length) ? prod.sizes : ['S','M','L','XL'];
    var sizeOpts = sizes.map(function(s){ return '<option value="'+s+'" '+(s===item.size?'selected':'')+'>'+s+'</option>'; }).join('');
    return '<div style="display:flex;flex-direction:column;gap:8px;padding:12px 0;border-bottom:1px solid var(--border);">' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;"><strong>'+title+'</strong><button class="close-btn remove-cart-btn" data-idx="'+idx+'">✕</button></div>' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;"><label style="font-size:.85rem;">'+dict.size+':</label><select class="size-select cart-size-sel" data-idx="'+idx+'" style="flex:1;">'+sizeOpts+'</select></div>' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;"><label style="font-size:.85rem;">'+dict.qty+':</label><input type="number" min="1" max="'+prod.stock+'" value="'+item.qty+'" class="cart-qty-inp" data-idx="'+idx+'" style="flex:1;" /><span class="muted">'+prod.price+' MAD × '+item.qty+' = '+(prod.price*item.qty)+' MAD</span></div>' +
      '</div>';
  }).join('');
  totalEl.textContent = total + ' MAD';
  container.querySelectorAll('.cart-size-sel').forEach(function(sel){
    sel.addEventListener('change', function(e){
      var idx=Number(e.target.dataset.idx);
      var item=cart[idx];
      var prod=products.find(function(p){ return p.id===item.id; });
      var newSize=e.target.value;
      var dup=cart.find(function(c,i){ return i!==idx && c.id===item.id && c.size===newSize; });
      if(dup){ showToast('Already in cart'); e.target.value=item.size; return; }
      item.size=newSize; saveCart();
    });
  });
  container.querySelectorAll('.cart-qty-inp').forEach(function(inp){
    inp.addEventListener('change', function(e){
      var idx=Number(e.target.dataset.idx);
      var item=cart[idx];
      var prod=products.find(function(p){ return p.id===item.id; });
      var v=Number(e.target.value);
      if(!Number.isInteger(v) || v<1) v=1;
      if(v > prod.stock) v=prod.stock;
      item.qty=v; saveCart();
    });
  });
}
document.getElementById('cartItems').addEventListener('click', function(e){
  var btn=e.target.closest('.remove-cart-btn');
  if(!btn) return;
  cart.splice(Number(btn.dataset.idx),1);
  saveCart();
});
var cartDrawer=document.getElementById('cartDrawer');
document.getElementById('openCartBtn').addEventListener('click', function(){ cartDrawer.classList.add('open'); });
document.getElementById('closeCartBtn').addEventListener('click', function(){ cartDrawer.classList.remove('open'); });
document.getElementById('checkoutForm').addEventListener('submit', function(e){
  e.preventDefault();
  if(cart.length===0) return;
  var form=e.target;
  fetch('/api/orders', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      customerName: document.getElementById('custName').value,
      phone: document.getElementById('custPhone').value,
      city: document.getElementById('custCity').value,
      address: document.getElementById('custAddress').value,
      items: cart
    })
  }).then(function(res){ return res.json().then(function(d){ return {ok:res.ok, data:d}; }); })
  .then(function(r){
    if(!r.ok){ showToast(r.data.error || 'Error'); return; }
    var total = r.data.total;
    var itemsText = cart.map(function(it, i){ var prod=products.find(function(p){return p.id===it.id;}); var img = prod ? prod.image : ''; var cleanImg = (img && img.startsWith('http')) ? img.split('?')[0] : img; var name = prod ? (prod.name[currentLang]||prod.name.en) : it.id; var line = (i+1) + '. ' + name + '\\n   Size: ' + it.size + ' | Qty: ' + it.qty + ' | Price: ' + (prod? prod.price*it.qty : 0) + ' MAD'; if (cleanImg && cleanImg.startsWith('http')) line += '\\n' + cleanImg; else if (img && img.startsWith('data:')) line += '\\n(image attached)'; return line; }).join('\\n\\n');
    var msg = 'NEW ORDER: ' + r.data.orderId + '\\n\\n--- Customer ---\\nName: ' + document.getElementById('custName').value + '\\nPhone: ' + document.getElementById('custPhone').value + '\\nCity: ' + document.getElementById('custCity').value + '\\nAddress: ' + document.getElementById('custAddress').value + '\\n\\n--- Items ---\\n' + itemsText + '\\n\\n--- Total ---\\nTotal: ' + total + ' MAD';

    window.location.href = 'https://wa.me/' + ADMIN_PHONE + '?text=' + encodeURIComponent(msg);
    try { var fp = products.find(function(p){return p.id===cart[0].id;}); if (fp && fp.image && fp.image.startsWith('http')) window.open(fp.image, '_blank'); } catch(e) {}
    cart=[]; saveCart(); form.reset(); cartDrawer.classList.remove('open');
    fetchProducts(); showToast(i18n[currentLang].orderSuccess + r.data.orderId);
  });
});

// Image Upload
var chooseImgBtn=document.getElementById('chooseImgBtn');
var prodImageFile=document.getElementById('prodImageFile');
var imgPreview=document.getElementById('imgPreview');
chooseImgBtn.addEventListener('click', function(){ prodImageFile.click(); });
prodImageFile.addEventListener('change', function(e){
  var file = e.target.files && e.target.files[0];
  if(!file) return;
  if(!file.type.startsWith('image/')){ showToast('Invalid image'); return; }
  if(file.size > 3*1024*1024){ showToast('Image too large (max 3MB)'); return; }
  var reader=new FileReader();
  reader.onload=function(ev){
    var img=new Image();
    img.onload=function(){
      var maxDim=900, w=img.width, h=img.height;
      if(w>maxDim||h>maxDim){ if(w>h){h=Math.round(h*maxDim/w);w=maxDim;} else {w=Math.round(w*maxDim/h);h=maxDim;} }
      var canvas=document.createElement('canvas');
      canvas.width=w; canvas.height=h;
      canvas.getContext('2d').drawImage(img,0,0,w,h);
      currentImageData = canvas.toDataURL('image/jpeg',0.82);
      imgPreview.src=currentImageData; imgPreview.style.display='block';
    };
    img.src=ev.target.result;
  };
  reader.readAsDataURL(file);
});

// Edit image upload
var editChooseImgBtn=document.getElementById('editChooseImgBtn');
var editImageFile=document.getElementById('editImageFile');
var editImgPreview=document.getElementById('editImgPreview');
if(editChooseImgBtn){
  editChooseImgBtn.addEventListener('click', function(){ editImageFile.click(); });
  editImageFile.addEventListener('change', function(e){
    var file = e.target.files && e.target.files[0];
    if(!file) return;
    if(!file.type.startsWith('image/')){ showToast('Invalid image'); return; }
    if(file.size > 3*1024*1024){ showToast('Image too large (max 3MB)'); return; }
    var reader=new FileReader();
    reader.onload=function(ev){
      var img=new Image();
      img.onload=function(){
        var maxDim=900, w=img.width, h=img.height;
        if(w>maxDim||h>maxDim){ if(w>h){h=Math.round(h*maxDim/w);w=maxDim;} else {w=Math.round(w*maxDim/h);h=maxDim;} }
        var canvas=document.createElement('canvas');
        canvas.width=w; canvas.height=h;
        canvas.getContext('2d').drawImage(img,0,0,w,h);
        editImageData = canvas.toDataURL('image/jpeg',0.82);
        editImgPreview.src=editImageData; editImgPreview.style.display='block';
      };
      img.src=ev.target.result;
    };
    reader.readAsDataURL(file);
  });
}

// 5-Click Secret Admin
var brandClicks=0, clickTimer=null;
var adminModal=document.getElementById('adminModal');
document.getElementById('brandLogo').addEventListener('click', function(){
  brandClicks+=1; clearTimeout(clickTimer);
  clickTimer=setTimeout(function(){ brandClicks=0; }, 1800);
  if(brandClicks>=5){ brandClicks=0; openAdminModal(); }
});
function openAdminModal(){
  adminModal.classList.add('open');
  fetch('/api/admin/check').then(function(res){
    if(res.ok){ showAdminDashboard(); }
    else { document.getElementById('adminLoginView').classList.remove('hidden'); document.getElementById('adminDashboardView').classList.add('hidden'); }
  });
}
document.getElementById('closeAdminBtn').addEventListener('click', function(){
  fetch('/api/admin/logout', {method:'POST'}).then(function(){ adminModal.classList.remove('open'); });
});
document.getElementById('adminLoginForm').addEventListener('submit', function(e){
  e.preventDefault();
  var errEl=document.getElementById('adminLoginError'); errEl.textContent='';
  fetch('/api/admin/login', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ password: document.getElementById('adminPasswordInput').value })
  }).then(function(res){
    if(!res.ok) return res.json().then(function(d){ errEl.textContent = d.error || 'Access denied'; });
    e.target.reset();
    showAdminDashboard();
  });
});
document.getElementById('adminLogoutBtn').addEventListener('click', function(){
  fetch('/api/admin/logout', {method:'POST'}).then(function(){ adminModal.classList.remove('open'); });
});

// Change Password
document.getElementById('changePwdBtn').addEventListener('click', function(){
  document.getElementById('changePwdBox').classList.toggle('hidden');
});
document.getElementById('cpCancelBtn').addEventListener('click', function(){
  document.getElementById('changePwdBox').classList.add('hidden');
});
document.getElementById('cpSaveBtn').addEventListener('click', function(){
  var errEl=document.getElementById('cpError'); errEl.textContent='';
  var cur=document.getElementById('cpCurrent').value;
  var nw=document.getElementById('cpNew').value;
  var cf=document.getElementById('cpConfirm').value;
  var dict=i18n[currentLang];
  if(nw.length < 8){ errEl.textContent = dict.pwdShort; return; }
  if(nw !== cf){ errEl.textContent = dict.pwdMismatch; return; }
  fetch('/api/admin/change-password', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ currentPassword: cur, newPassword: nw })
  }).then(function(res){
    if(!res.ok) return res.json().then(function(d){ errEl.textContent = d.error || 'Error'; });
    document.getElementById('cpCurrent').value='';
    document.getElementById('cpNew').value='';
    document.getElementById('cpConfirm').value='';
    document.getElementById('changePwdBox').classList.add('hidden');
    showToast(dict.pwdChanged);
  });
});

function showAdminDashboard(){
  document.getElementById('adminLoginView').classList.add('hidden');
  document.getElementById('adminDashboardView').classList.remove('hidden');
  renderAdminProducts();
  loadAdminOrders();
}
document.querySelectorAll('.tab-btn').forEach(function(btn){
  btn.addEventListener('click', function(){
    document.querySelectorAll('.tab-btn').forEach(function(b){ b.classList.remove('active'); });
    btn.classList.add('active');
    document.querySelectorAll('.tab-content').forEach(function(c){ c.classList.add('hidden'); });
    document.getElementById(btn.dataset.tab).classList.remove('hidden');
  });
});
function renderAdminProducts(){
  document.getElementById('adminProductsList').innerHTML = products.map(function(p){
    return '<div class="admin-row"><div style="display:flex;align-items:center;gap:10px;"><img src="' + (p.image.startsWith('/uploads/')?p.image:escapeHTML(p.image)) + '" style="width:48px;height:48px;object-fit:cover;border-radius:8px;" /><div><strong>' + escapeHTML(p.name[currentLang]||p.name.en) + '</strong> <span class="muted">(' + p.price + ' MAD | Stock: ' + p.stock + ' | ' + (p.sizes||[]).join(',') + ')</span></div></div><div style="display:flex;gap:6px;"><button class="btn-outline edit-prod-btn" data-id="' + escapeHTML(p.id) + '">' + i18n[currentLang].edit + '</button><button class="btn-outline del-prod-btn" data-id="' + escapeHTML(p.id) + '">' + i18n[currentLang].delete + '</button></div></div>';
  }).join('');
}
document.getElementById('adminProductsList').addEventListener('click', function(e){
  var editBtn = e.target.closest('.edit-prod-btn');
  var delBtn = e.target.closest('.del-prod-btn');
  if(delBtn){
    fetch('/api/products/' + encodeURIComponent(delBtn.dataset.id), {method:'DELETE'}).then(function(res){
      if(res.ok) fetchProducts().then(renderAdminProducts);
    });
    return;
  }
  if(editBtn){
    var p = products.find(function(x){ return x.id===editBtn.dataset.id; });
    if(!p) return;
    editingProductId = p.id;
    editImageData = null;
    document.getElementById('editProdId').textContent = p.id;
    document.getElementById('editNameEn').value = p.name.en;
    document.getElementById('editNameFr').value = p.name.fr;
    document.getElementById('editNameAr').value = p.name.ar;
    document.getElementById('editCategory').value = p.category;
    document.getElementById('editPrice').value = p.price;
    document.getElementById('editStock').value = p.stock;
    document.querySelectorAll('.edit-size-cb').forEach(function(cb){ cb.checked = (p.sizes||[]).includes(cb.value); });
    var prev = document.getElementById('editImgPreview');
    prev.src = p.image.startsWith('/uploads/') ? p.image : p.image;
    prev.style.display = 'block';
    document.getElementById('editProductBox').classList.remove('hidden');
    document.getElementById('editProductBox').scrollIntoView({behavior:'smooth'});
  }
});
document.getElementById('editCancelBtn').addEventListener('click', function(){
  document.getElementById('editProductBox').classList.add('hidden');
  editingProductId = null; editImageData = null;
});
document.getElementById('editProductForm').addEventListener('submit', function(e){
  e.preventDefault();
  if(!editingProductId) return;
  var p = products.find(function(x){ return x.id===editingProductId; });
  if(!p) return;
  var form = e.target;
  var sizes = Array.from(document.querySelectorAll('.edit-size-cb:checked')).map(function(cb){ return cb.value; });
  if(sizes.length===0){ showToast('Select at least one size'); return; }
  var payload = {
    nameEn: form.querySelector('#editNameEn').value,
    nameFr: form.querySelector('#editNameFr').value,
    nameAr: form.querySelector('#editNameAr').value,
    category: form.querySelector('#editCategory').value,
    price: form.querySelector('#editPrice').value,
    stock: form.querySelector('#editStock').value,
    sizes: sizes
  };
  if(editImageData) payload.imageData = editImageData;
  fetch('/api/products/' + encodeURIComponent(editingProductId), {
    method:'PATCH',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify(payload)
  }).then(function(res){
    if(res.ok){
      document.getElementById('editProductBox').classList.add('hidden');
      editingProductId = null; editImageData = null;
      fetchProducts().then(renderAdminProducts);
      showToast('Product updated!');
    } else {
      res.json().then(function(d){ showToast(d.error || 'Error'); });
    }
  });
});
document.getElementById('addProductForm').addEventListener('submit', function(e){
  e.preventDefault();
  var form = e.target;
  if(!currentImageData){ showToast('Please choose an image'); return; }
  var sizes = Array.from(document.querySelectorAll('.add-size-cb:checked')).map(function(cb){ return cb.value; });
  if(sizes.length===0){ showToast('Select at least one size'); return; }
  fetch('/api/products', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      nameEn: document.getElementById('prodNameEn').value,
      nameFr: document.getElementById('prodNameFr').value,
      nameAr: document.getElementById('prodNameAr').value,
      category: document.getElementById('prodCategory').value,
      price: document.getElementById('prodPrice').value,
      stock: document.getElementById('prodStock').value,
      sizes: sizes,
      imageData: currentImageData
    })
  }).then(function(res){
    if(res.ok){
      form.reset();
      document.querySelectorAll('.add-size-cb').forEach(function(cb,i){ cb.checked = (i<2); });
      currentImageData=null; imgPreview.style.display='none'; imgPreview.src='';
      fetchProducts().then(renderAdminProducts);
      showToast('Product added!');
    } else {
      res.json().then(function(d){ showToast(d.error || 'Error'); });
    }
  });
});
function loadAdminOrders(){
  fetch('/api/orders').then(function(res){ return res.ok ? res.json() : []; }).then(function(orders){
    var list=document.getElementById('adminOrdersList');
    list.innerHTML = orders.length===0 ? '<p class="muted">No orders yet.</p>' : orders.map(function(o){
      return '<div class="admin-row"><div><strong>' + escapeHTML(o.id) + ' — ' + escapeHTML(o.customerName) + '</strong><div class="muted">' + escapeHTML(o.phone) + ' | ' + escapeHTML(o.city) + ' — ' + o.total + ' MAD</div></div><select class="order-status-sel" data-id="' + escapeHTML(o.id) + '"><option value="pending"' + (o.status==='pending'?' selected':'') + '>Pending</option><option value="confirmed"' + (o.status==='confirmed'?' selected':'') + '>Confirmed</option><option value="shipped"' + (o.status==='shipped'?' selected':'') + '>Shipped</option></select></div>';
    }).join('');
  });
}
document.getElementById('adminOrdersList').addEventListener('change', function(e){
  var sel=e.target.closest('.order-status-sel');
  if(!sel) return;
  fetch('/api/orders/' + encodeURIComponent(sel.dataset.id), {
    method:'PATCH',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ status: sel.value })
  }).then(function(){ showToast('Order updated'); });
});

applyLanguage(currentLang);
fetchProducts();
`;

// ================= HTTP SERVER & ROUTING =================
// Every request goes through handleRequest; unexpected throws return a generic
// 500 (never a stack trace) and are written to the security log instead.
const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((err) => {
    securityLog('unhandled_request_error', { msg: err && err.message ? String(err.message).slice(0, 300) : 'unknown', url: (req.url || '').slice(0, 200) });
    try {
      if (!res.headersSent) sendJSON(res, 500, { error: 'Internal server error' });
      else res.end();
    } catch { /* headers already sent */ }
  });
});

async function handleRequest(req, res) {
  const urlPath = (req.url || '/').split('?')[0];
  const ip = req.socket.remoteAddress || 'unknown';

  if (req.method === 'GET' && urlPath.startsWith('/uploads/')) {
    const filename = path.basename(urlPath);
    const filePath = path.join(UPLOADS_DIR, filename);
    if (fs.existsSync(filePath)) {
      const ext = path.extname(filename).toLowerCase();
      const mime = ext === '.png' ? 'image/png' : (ext === '.jpg' || ext === '.jpeg') ? 'image/jpeg' : ext === '.webp' ? 'image/webp' : ext === '.gif' ? 'image/gif' : 'application/octet-stream';
      setSecurityHeaders(res);
      res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'public, max-age=31536000, immutable' });
      return res.end(fs.readFileSync(filePath));
    }
    return sendJSON(res, 404, { error: 'Not found' });
  }

  if (urlPath.startsWith('/api/') && isRateLimited('api:' + ip, 120, 60 * 1000)) {
    return sendJSON(res, 429, { error: 'Too many requests' });
  }

  if (req.method === 'GET' && urlPath === '/') {
    setSecurityHeaders(res); res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(HTML_CONTENT);
  }
  if (req.method === 'GET' && urlPath === '/style.css') {
    setSecurityHeaders(res); res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' }); return res.end(CSS_CONTENT);
  }
  if (req.method === 'GET' && urlPath === '/app.js') {
    setSecurityHeaders(res); res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' }); return res.end(JS_CONTENT);
  }

  if (req.method === 'GET' && urlPath === '/api/products') {
    return sendJSON(res, 200, readDB().products);
  }

  if (req.method === 'POST' && urlPath === '/api/orders') {
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    try {
      const { customerName, phone, city, address, items } = await readJsonBody(req);
      if (typeof customerName !== 'string' || customerName.trim().length < 2 ||
          typeof phone !== 'string' || phone.trim().length < 8 ||
          typeof city !== 'string' || city.trim().length < 2 ||
          typeof address !== 'string' || address.trim().length < 4 ||
          !Array.isArray(items) || items.length === 0 || items.length > 50) {
        return sendJSON(res, 400, { error: 'Invalid order details' });
      }
      const db = readDB();
      let total = 0;
      const verifiedItems = [];
      for (const item of items) {
        const product = db.products.find((p) => p.id === item.id);
        const qty = Number(item.qty);
        if (!product || !Number.isInteger(qty) || qty <= 0 || qty > product.stock || qty > 20) {
          return sendJSON(res, 400, { error: 'Product unavailable or insufficient stock' });
        }
        const size = ['S','M','L','XL'].includes(item.size) ? item.size : 'M';
        if (!product.sizes.includes(size)) {
          return sendJSON(res, 400, { error: 'Size not available for this product' });
        }
        product.stock -= qty;
        total += product.price * qty;
        verifiedItems.push({ id: product.id, name: product.name, price: product.price, qty, size });
      }
      const order = {
        id: 'ORD-' + Date.now(),
        customerName: customerName.trim().slice(0, 80),
        phone: phone.trim().slice(0, 30),
        city: city.trim().slice(0, 50),
        address: address.trim().slice(0, 200),
        items: verifiedItems,
        total,
        status: 'pending',
        createdAt: new Date().toISOString()
      };
      db.orders.unshift(order);
      writeDB(db);
      securityLog('order_created', { ip, orderId: order.id, total });
      return sendJSON(res, 201, { orderId: order.id, total: order.total });
    } catch (err) {
      return sendJSON(res, 400, { error: publicError(err, 'order_error') });
    }
  }

  if (req.method === 'POST' && urlPath === '/api/admin/login') {
    if (isRateLimited('login:' + ip, 5, 15 * 60 * 1000)) {
      securityLog('login_rate_limited', { ip });
      return sendJSON(res, 429, { error: 'Too many login attempts. Try again in 15 minutes.' });
    }
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    try {
      const { password } = await readJsonBody(req);
      const db = readDB();
      if (!verifyPassword(password, db)) {
        securityLog('login_failed', { ip });
        return sendJSON(res, 401, { error: 'Wrong password' });
      }
      const token = createToken({ role: 'admin', sv: db.settings.sessionVersion });
      securityLog('login_success', { ip });
      const secureFlag = process.env.NODE_ENV === 'production' ? '; Secure' : '';
      return sendJSON(res, 200, { ok: true }, {
        'Set-Cookie': `bader_admin_token=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=14400${secureFlag}`
      });
    } catch (err) {
      return sendJSON(res, 400, { error: publicError(err, 'login_error') });
    }
  }

  if (req.method === 'POST' && urlPath === '/api/admin/logout') {
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    securityLog('logout', { ip });
    return sendJSON(res, 200, { ok: true }, {
      'Set-Cookie': 'bader_admin_token=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'
    });
  }

  if (req.method === 'GET' && urlPath === '/api/admin/check') {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    return sendJSON(res, 200, { authenticated: true });
  }

  if (req.method === 'POST' && urlPath === '/api/admin/change-password') {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    if (isRateLimited('chgpwd:' + ip, 5, 15 * 60 * 1000)) {
      return sendJSON(res, 429, { error: 'Too many attempts. Try again later.' });
    }
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    try {
      const { currentPassword, newPassword } = await readJsonBody(req);
      const db = readDB();
      if (!verifyPassword(currentPassword, db)) {
        return sendJSON(res, 401, { error: 'Current password is wrong' });
      }
      if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 128) {
        return sendJSON(res, 400, { error: 'Password must be 8-128 characters' });
      }
      const newSalt = genSalt();
      db.settings.adminSalt = newSalt;
      db.settings.adminPasswordHash = hashPassword(newPassword, newSalt);
      db.settings.sessionVersion = (db.settings.sessionVersion || 1) + 1; // invalidate all existing sessions
      writeDB(db);
      securityLog('password_changed', { ip });
      return sendJSON(res, 200, { ok: true });
    } catch (err) {
      return sendJSON(res, 400, { error: publicError(err, 'change_password_error') });
    }
  }

  // Protected Admin API
  if (req.method === 'POST' && urlPath === '/api/products') {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    try {
      const { nameEn, nameFr, nameAr, category, price, stock, sizes, imageData } = await readJsonBody(req);
      const numPrice = Number(price);
      const numStock = Number(stock);
      if (!nameEn || !nameFr || !nameAr ||
          !['hoodies', 'jackets', 'tshirts', 'pants', 'glasses', 'shoes'].includes(category) ||
          !Number.isFinite(numPrice) || numPrice <= 0 || numPrice > 100000 ||
          !Number.isInteger(numStock) || numStock < 0 || numStock > 100000) {
        return sendJSON(res, 400, { error: 'Invalid product fields' });
      }
      const validSizes = Array.isArray(sizes) ? sizes.filter(s => VALID_SIZES.includes(s)) : [];
      if (validSizes.length === 0) {
        return sendJSON(res, 400, { error: 'Select at least one size' });
      }
      let image = null;
      if (imageData) {
        image = saveUploadedImage(imageData);
        if (!image) return sendJSON(res, 400, { error: 'Invalid or too large image (max 3MB)' });
      } else {
        return sendJSON(res, 400, { error: 'Image is required' });
      }
      const db = readDB();
      const newProduct = {
        id: 'p' + Date.now(),
        name: { en: String(nameEn).trim().slice(0, 80), fr: String(nameFr).trim().slice(0, 80), ar: String(nameAr).trim().slice(0, 80) },
        category,
        price: numPrice,
        stock: numStock,
        sizes: validSizes,
        image
      };
      db.products.unshift(newProduct);
      writeDB(db);
      securityLog('product_created', { ip, id: newProduct.id, category });
      return sendJSON(res, 201, newProduct);
    } catch (err) {
      return sendJSON(res, 400, { error: publicError(err, 'product_create_error') });
    }
  }

  // Edit product
  if (req.method === 'PATCH' && urlPath.startsWith('/api/products/')) {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    const id = decodeURIComponent(urlPath.replace('/api/products/', ''));
    if (!/^p\d{1,20}$/.test(id)) return sendJSON(res, 400, { error: 'Invalid product id' });
    try {
      const body = await readJsonBody(req);
      const db = readDB();
      const product = db.products.find((p) => p.id === id);
      if (!product) return sendJSON(res, 404, { error: 'Product not found' });

      if (body.nameEn !== undefined) product.name.en = String(body.nameEn).trim().slice(0, 80);
      if (body.nameFr !== undefined) product.name.fr = String(body.nameFr).trim().slice(0, 80);
      if (body.nameAr !== undefined) product.name.ar = String(body.nameAr).trim().slice(0, 80);
      if (body.category !== undefined && ['hoodies','jackets','tshirts','pants','glasses','shoes'].includes(body.category)) product.category = body.category;
      if (body.price !== undefined) {
        const np = Number(body.price);
        if (Number.isFinite(np) && np > 0 && np <= 100000) product.price = np;
      }
      if (body.stock !== undefined) {
        const ns = Number(body.stock);
        if (Number.isInteger(ns) && ns >= 0 && ns <= 100000) product.stock = ns;
      }
      if (Array.isArray(body.sizes)) {
        const vs = body.sizes.filter(s => VALID_SIZES.includes(s));
        if (vs.length > 0) product.sizes = vs;
      }
      if (body.imageData) {
        const img = saveUploadedImage(body.imageData);
        if (!img) return sendJSON(res, 400, { error: 'Invalid or too large image (max 3MB)' });
        product.image = img;
      }
      writeDB(db);
      securityLog('product_updated', { ip, id });
      return sendJSON(res, 200, product);
    } catch (err) {
      return sendJSON(res, 400, { error: publicError(err, 'product_update_error') });
    }
  }

  if (req.method === 'DELETE' && urlPath.startsWith('/api/products/')) {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    const id = decodeURIComponent(urlPath.replace('/api/products/', ''));
    if (!/^p\d{1,20}$/.test(id)) return sendJSON(res, 400, { error: 'Invalid product id' });
    const db = readDB();
    const prevLen = db.products.length;
    db.products = db.products.filter((p) => p.id !== id);
    if (db.products.length === prevLen) return sendJSON(res, 404, { error: 'Not found' });
    writeDB(db);
    securityLog('product_deleted', { ip, id });
    return sendJSON(res, 200, { ok: true });
  }

  if (req.method === 'GET' && urlPath === '/api/orders') {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    return sendJSON(res, 200, readDB().orders);
  }

  if (req.method === 'PATCH' && urlPath.startsWith('/api/orders/')) {
    if (!getAdminSession(req)) return sendJSON(res, 401, { error: 'Unauthorized' });
    if (!originOk(req)) return sendJSON(res, 403, { error: 'Forbidden origin' });
    try {
      const id = decodeURIComponent(urlPath.replace('/api/orders/', ''));
      if (!/^ORD-\d{1,20}$/.test(id)) return sendJSON(res, 400, { error: 'Invalid order id' });
      const { status } = await readJsonBody(req);
      if (!['pending', 'confirmed', 'shipped'].includes(status)) {
        return sendJSON(res, 400, { error: 'Invalid status' });
      }
      const db = readDB();
      const order = db.orders.find((o) => o.id === id);
      if (!order) return sendJSON(res, 404, { error: 'Order not found' });
      order.status = status;
      writeDB(db);
      securityLog('order_status_changed', { ip, id, status });
      return sendJSON(res, 200, order);
    } catch (err) {
      return sendJSON(res, 400, { error: publicError(err, 'order_update_error') });
    }
  }

  sendJSON(res, 404, { error: 'Not found' });
}

// Log fatal errors instead of printing stack traces to stdout / crashing silently.
process.on('uncaughtException', (err) => securityLog('uncaught_exception', { msg: err && String(err.message).slice(0, 300) }));
process.on('unhandledRejection', (err) => securityLog('unhandled_rejection', { msg: err && String(err && err.message).slice(0, 300) }));

server.listen(PORT, '0.0.0.0', () => {
  console.log('BADER Store running on http://localhost:' + PORT);
  // Print LAN URLs so a phone/tablet on the same Wi-Fi can open THE SAME site (single source of truth).
  try {
    const os = require('os');
    const ifs = os.networkInterfaces();
    for (const name of Object.keys(ifs)) {
      for (const i of ifs[name] || []) {
        if ((i.family === 'IPv4' || i.family === 4) && !i.internal) {
          console.log('  Same Wi-Fi? Open on your phone:  http://' + i.address + ':' + PORT);
        }
      }
    }
  } catch { /* ignore */ }
  if (process.env.NODE_ENV !== 'production') {
    console.log('NOTE: set NODE_ENV=production and ADMIN_PASSWORD + JWT_SECRET env vars before deploying.');
  }
});
