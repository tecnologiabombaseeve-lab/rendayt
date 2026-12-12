require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const { doubleCsrf } = require('csrf-csrf');
const { body, validationResult } = require('express-validator');
const path = require('path');

const pool = require('./db');
const asaas = require('./services/asaas');
const adRevenue = require('./services/adRevenue');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const ADS_DAILY_LIMIT = 20;
const CDI_YEAR = 0.1065;

// OBRIGATÓRIO PARA O RENDER: Confiar no proxy para gerar URLs HTTPS corretas
app.set('trust proxy', 1);

/* ---------- initDb ---------- */
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      photo TEXT,
      cpf_cnpj TEXT,
      pix_key TEXT,
      asaas_customer_id TEXT,
      balance NUMERIC(14,2) DEFAULT 0,
      yield_total NUMERIC(14,2) DEFAULT 0,
      ad_total NUMERIC(14,2) DEFAULT 0,
      ads_today INT DEFAULT 0,
      ads_date DATE DEFAULT CURRENT_DATE,
      last_yield_at TIMESTAMPTZ DEFAULT NOW(),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL,
      label TEXT NOT NULL,
      amount NUMERIC(14,2) NOT NULL,
      extra TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(user_id, created_at DESC);`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ad_impressions (
      id SERIAL PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      slot TEXT,
      platform TEXT,
      page_url TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_imp_user ON ad_impressions(user_id, created_at DESC);`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pix_charges (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(14,2) NOT NULL,
      status TEXT DEFAULT 'pending',
      qr_code TEXT,
      copy_paste TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      paid_at TIMESTAMPTZ
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS "session" (
      "sid" varchar NOT NULL COLLATE "default",
      "sess" json NOT NULL,
      "expire" timestamp(6) NOT NULL,
      CONSTRAINT "session_pkey" PRIMARY KEY ("sid")
    );
  `);
  await pool.query(`CREATE INDEX IF NOT EXISTS "IDX_session_expire" ON "session" ("expire");`);
}
initDb().catch(err => { console.error('DB init failed:', err); process.exit(1); });

/* ---------- Segurança: headers ---------- */
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://pagead2.googlesyndication.com",
                  "https://www.googletagservices.com", "https://adservice.google.com",
                  "https://googleads.g.doubleclick.net", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https://*.googleusercontent.com",
               "https://*.googlesyndication.com", "https://*.gstatic.com",
               "https://*.doubleclick.net"],
      connectSrc: ["'self'", "https://pagead2.googlesyndication.com", "https://*.doubleclick.net"],
      frameSrc: ["'self'", "https://googleads.g.doubleclick.net", "https://tpc.googlesyndication.com"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));

app.use(express.json({ limit: '64kb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
app.use(rateLimit({ windowMs: 60000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false }));
const authLimiter = rateLimit({ windowMs: 15 * 60000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false });

/* ---------- Sessão ---------- */
app.use(session({
  store: new PgSession({ pool, tableName: 'session', createTableIfMissing: false }),
  name: 'sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: { 
    httpOnly: true, 
    secure: IS_PROD, 
    sameSite: 'lax', 
    maxAge: 7 * 24 * 3600 * 1000 
  }
}));

/* ---------- CSRF ---------- */
const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET || process.env.SESSION_SECRET,
  cookieName: '__Host-csrf',
  cookieOptions: { httpOnly: true, sameSite: 'lax', secure: IS_PROD, path: '/' },
  size: 64,
  ignoredMethods: ['GET', 'HEAD', 'OPTIONS']
});
app.get('/api/csrf-token', (req, res) => res.json({ csrfToken: generateToken(req, res) }));
app.use(doubleCsrfProtection);

/* ---------- Passport Google + PKCE ---------- */
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: process.env.GOOGLE_CALLBACK_URL,
  proxy: true, // <--- A CORREÇÃO AQUI (Essencial para o Render)
  pkce: true,
  state: true
}, async (accessToken, refreshToken, profile, done) => {
  try {
    const email = profile.emails?.[0]?.value;
    if (!email) return done(new Error('sem e-mail'));
    const existing = await pool.query('SELECT id FROM users WHERE id = $1', [profile.id]);
    if (existing.rows.length) return done(null, { id: profile.id });
    await pool.query(
      `INSERT INTO users (id, name, email, photo) VALUES ($1,$2,$3,$4)`,
      [profile.id, profile.displayName || 'Usuário', email, profile.photos?.[0]?.value || null]
    );
    return done(null, { id: profile.id });
  } catch (e) { done(e); }
}));

passport.serializeUser((u, done) => done(null, u.id));
passport.deserializeUser(async (id, done) => {
  const r = await pool.query('SELECT id FROM users WHERE id = $1', [id]);
  done(null, r.rows[0] ? { id: r.rows[0].id } : false);
});
app.use(passport.initialize());
app.use(passport.session());

/* ---------- Auth (ROTAS DE LOGIN FICAM AQUI) ---------- */
app.get('/auth/google', authLimiter,
  passport.authenticate('google', { scope: ['profile', 'email'], prompt: 'select_account' }));

app.get('/auth/google/callback',
  (req, res, next) => {
    console.log('✅ Rota de callback do Google foi acionada!');
    next();
  },
  passport.authenticate('google', { failureRedirect: '/?login=failed' }),
  (req, res) => res.redirect('/')
);

app.get('/logout', (req, res) =>
  req.logout(() => req.session.destroy(() => res.redirect('/'))));

/* ---------- Helpers ---------- */
function auth(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated() && req.user) return next();
  return res.status(401).json({ error: 'unauthorized' });
}

function adminOnly(req, res, next) {
  if (req.isAuthenticated && req.user && req.user.email === process.env.ADMIN_EMAIL) return next();
  return res.status(403).json({ error: 'forbidden' });
}

async function accrueYield(user) {
  const last = user.last_yield_at ? new Date(user.last_yield_at).getTime() : Date.now();
  const days = (Date.now() - last) / 86400000;
  if (days <= 0 || Number(user.balance) <= 0) return { gain: 0, newBalance: Number(user.balance) };
  const rate = Math.pow(1 + CDI_YEAR, 1 / 365) - 1;
  const gain = Number(user.balance) * rate * days;
  return { gain, newBalance: Number(user.balance) + gain };
}

/* ---------- Config pública ---------- */
app.get('/api/config', (req, res) => {
  res.json({
    adsenseClientId: process.env.ADSENSE_CLIENT_ID || '',
    adsenseSlots: {
      dashboard: process.env.ADSENSE_SLOT_DASHBOARD || '',
      wallet: process.env.ADSENSE_SLOT_WALLET || ''
    },
    ecpm: Number(process.env.ECPM_BRL || 6.00),
    adsDailyLimit: ADS_DAILY_LIMIT,
    asaasConfigured: !!process.env.ASAAS_API_KEY
  });
});

/* ---------- /api/me ---------- */
app.get('/api/me', auth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    if (!rows.length) return res.status(401).json({ error: 'não encontrado' });
    const u = rows[0];
    const { gain, newBalance } = await accrueYield(u);
    const today = new Date().toISOString().slice(0, 10);
    const adsDate = u.ads_date ? new Date(u.ads_date).toISOString().slice(0, 10) : null;
    let adsToday = u.ads_today;
    if (adsDate !== today) adsToday = 0;
    if (gain > 0 || adsDate !== today) {
      await pool.query(
        `UPDATE users SET balance=$1, yield_total=yield_total+$2, last_yield_at=NOW(),
         ads_today=$3, ads_date=$4 WHERE id=$5`,
        [newBalance, gain, adsToday, today, u.id]
      );
    }
    const tx = await pool.query(
      `SELECT type, label, amount, extra, created_at AS date
       FROM transactions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100`,
      [u.id]
    );
    const earnings = await adRevenue.estimateMonthlyEarnings(u.id);
    res.json({
      id: u.id,
      name: u.name,
      email: u.email,
      photo: u.photo,
      balance: newBalance,
      yieldTotal: Number(u.yield_total) + gain,
      adTotal: Number(u.ad_total),
      adsToday,
      adsLimit: ADS_DAILY_LIMIT,
      cdi: CDI_YEAR * 100,
      pixKey: u.pix_key,
      cpfCnpj: u.cpf_cnpj,
      transactions: tx.rows,
      estimatedEarnings: earnings,
      isAdmin: u.email === process.env.ADMIN_EMAIL
    });
  } catch (e) { next(e); }
});

/* ---------- Depósito Pix real ---------- */
app.post('/api/pix/charge', auth,
  body('amount').isFloat({ min: 5, max: 50000 }).toFloat(),
  async (req, res, next) => {
    if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'valor inválido (mín R$ 5)' });
    if (!process.env.ASAAS_API_KEY) return res.status(503).json({ error: 'Asaas não configurado' });
    const amount = Math.round(req.body.amount * 100) / 100;
    try {
      const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
      const u = rows[0];
      let customerId = u.asaas_customer_id;
      if (!customerId) {
        const c = await asaas.createCustomer({
          name: u.name, email: u.email, cpfCnpj: u.cpf_cnpj, externalReference: u.id
        });
        customerId = c.id;
        await pool.query('UPDATE users SET asaas_customer_id=$1 WHERE id=$2', [customerId, u.id]);
      }
      const charge = await asaas.createPixCharge({
        customerId, amount,
        description: 'Depósito Rendayt',
        externalReference: `${u.id}:${Date.now()}`
      });
      await pool.query(
        `INSERT INTO pix_charges (id, user_id, amount, status, qr_code, copy_paste)
         VALUES ($1,$2,$3,'pending',$4,$5)`,
        [charge.chargeId, u.id, amount, charge.qrCodeImage, charge.copyPaste]
      );
      res.json({ ok: true, ...charge, amount });
    } catch (e) {
      console.error('Asaas:', e.message);
      next(e);
    }
  }
);

/* ---------- Webhook Asaas ---------- */
app.post('/api/webhooks/asaas', async (req, res, next) => {
  try {
    if (!asaas.verifyWebhook(req.headers)) return res.status(401).json({ error: 'assinatura inválida' });
    const { event, payment } = req.body || {};
    if (!payment?.id) return res.sendStatus(200);
    if (event === 'PAYMENT_RECEIVED' || event === 'PAYMENT_CONFIRMED') {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const charge = await client.query(
          `SELECT * FROM pix_charges WHERE id=$1 AND status='pending' FOR UPDATE`,
          [payment.id]
        );
        if (charge.rows.length) {
          const c = charge.rows[0];
          await client.query(`UPDATE pix_charges SET status='paid', paid_at=NOW() WHERE id=$1`, [c.id]);
          await client.query(`UPDATE users SET balance=balance+$1 WHERE id=$2`, [c.amount, c.user_id]);
          await client.query(
            `INSERT INTO transactions (user_id, type, label, amount, extra) VALUES ($1,$2,$3,$4,$5)`,
            [c.user_id, 'deposit', 'Depósito via Pix', c.amount, `Asaas ${payment.id}`]
          );
        }
        await client.query('COMMIT');
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally { client.release(); }
    }
    res.sendStatus(200);
  } catch (e) { next(e); }
});

/* ---------- Saque Pix real ---------- */
app.post('/api/withdraw', auth,
  body('amount').isFloat({ min: 5, max: 50000 }).toFloat(),
  body('pixKey').isString().trim().isLength({ min: 3, max: 200 }),
  async (req, res, next) => {
    if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'dados inválidos' });
    if (!process.env.ASAAS_API_KEY) return res.status(503).json({ error: 'Asaas não configurado' });
    const amount = Math.round(req.body.amount * 100) / 100;
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE', [req.user.id]);
      const u = rows[0];
      if (Number(u.balance) < amount) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'saldo insuficiente' });
      }
      await client.query(
        'UPDATE users SET balance=balance-$1, pix_key=$2 WHERE id=$3',
        [amount, req.body.pixKey, u.id]
      );
      await client.query(
        `INSERT INTO transactions (user_id, type, label, amount, extra) VALUES ($1,$2,$3,$4,$5)`,
        [u.id, 'withdraw', 'Saque via Pix', -amount, req.body.pixKey.slice(0, 30)]
      );
      await client.query('COMMIT');
      const transfer = await asaas.createTransfer({
        amount, pixKey: req.body.pixKey, name: u.name, cpfCnpj: u.cpf_cnpj
      });
      res.json({ ok: true, transferId: transfer.id });
    } catch (e) {
      try {
        await pool.query('UPDATE users SET balance=balance+$1 WHERE id=$2', [amount, req.user.id]);
      } catch (_) {}
      next(e);
    } finally { client.release(); }
  }
);

/* ---------- Anúncio: registrar impressão ---------- */
app.post('/api/ads/impression', auth,
  body('slot').optional().isString().trim().isLength({ max: 32 }),
  body('platform').isIn(['web', 'app']),
  async (req, res, next) => {
    try {
      if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'dados inválidos' });
      const { rows } = await pool.query('SELECT ads_today, ads_date FROM users WHERE id=$1', [req.user.id]);
      const today = new Date().toISOString().slice(0, 10);
      const adsDate = rows[0].ads_date ? new Date(rows[0].ads_date).toISOString().slice(0, 10) : null;
      const adsToday = adsDate === today ? rows[0].ads_today : 0;
      if (adsToday >= ADS_DAILY_LIMIT) return res.status(400).json({ error: 'limite diário' });
      await adRevenue.recordImpression({
        userId: req.user.id,
        slot: req.body.slot || 'default',
        platform: req.body.platform,
        pageUrl: req.headers.referer
      });
      await pool.query('UPDATE users SET ads_today=$1, ads_date=$2 WHERE id=$3',
        [adsToday + 1, today, req.user.id]);
      res.json({ ok: true, adsToday: adsToday + 1, limit: ADS_DAILY_LIMIT });
    } catch (e) { next(e); }
  }
);

/* ---------- Perfil: atualizar chave Pix ---------- */
app.post('/api/profile/pix', auth,
  body('pixKey').isString().trim().isLength({ min: 3, max: 200 }),
  body('cpfCnpj').optional().isString().trim().isLength({ max: 20 }),
  async (req, res, next) => {
    try {
      if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'dados inválidos' });
      await pool.query(
        'UPDATE users SET pix_key=$1, cpf_cnpj=COALESCE($2, cpf_cnpj) WHERE id=$3',
        [req.body.pixKey, req.body.cpfCnpj || null, req.user.id]
      );
      res.json({ ok: true });
    } catch (e) { next(e); }
  }
);

/* ---------- Admin: stats ---------- */
app.get('/api/admin/stats', adminOnly, async (req, res, next) => {
  try {
    const { rows } = await pool.query(`
      SELECT user_id, slot, platform, COUNT(*)::int AS n
      FROM ad_impressions
      WHERE created_at >= date_trunc('month', NOW())
      GROUP BY user_id, slot, platform
      ORDER BY n DESC LIMIT 200
    `);
    res.json({ stats: rows });
  } catch (e) { next(e); }
});

/* ---------- Admin: settle (repasse) ---------- */
app.post('/api/admin/settle', adminOnly,
  body('totalRevenue').isFloat({ min: 0 }).toFloat(),
  async (req, res, next) => {
    try {
      const { rows } = await pool.query(`
        SELECT user_id, COUNT(*)::int AS n
        FROM ad_impressions
        WHERE created_at >= date_trunc('month', NOW())
        GROUP BY user_id
      `);
      const total = rows.reduce((s, r) => s + r.n, 0);
      if (total === 0) return res.json({ ok: true, distributed: 0, users: 0 });
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const r of rows) {
          const share = (r.n / total) * req.body.totalRevenue;
          await client.query('UPDATE users SET ad_total = ad_total + $1 WHERE id = $2', [share, r.user_id]);
          await client.query(
            `INSERT INTO transactions (user_id, type, label, amount, extra) VALUES ($1,$2,$3,$4,$5)`,
            [r.user_id, 'ad', 'Repasse de anúncios', share, `share ${(r.n / total * 100).toFixed(2)}%`]
          );
        }
        await client.query('COMMIT');
        res.json({ ok: true, distributed: req.body.totalRevenue, users: rows.length });
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally { client.release(); }
    } catch (e) { next(e); }
  }
);

/* ---------- Healthcheck ---------- */
app.get('/healthz', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', db: 'up' });
  } catch {
    res.status(503).json({ status: 'down' });
  }
});

/* ---------- Static + SPA ---------- */
// ATENÇÃO: Rotas estáticas e SPA ficam no FINAL, senão elas bloqueiam o /auth/google
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: IS_PROD ? 'erro interno' : err.message });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Rendayt rodando na porta ${PORT} (${IS_PROD ? 'produção' : 'dev'})`);
});
