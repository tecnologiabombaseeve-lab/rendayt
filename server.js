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
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const path = require('path');

const pool = require('./db');
const asaas = require('./services/asaas');
const yieldEngine = require('./services/yieldEngine');
const treasury = require('./services/treasury');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const POINTS_PER_REAL = 10000;
const MIN_WITHDRAW_BRL = parseFloat(process.env.MIN_WITHDRAW_BRL || '1.00');
const PLATFORM_FEE = parseFloat(process.env.PLATFORM_FEE_PERCENT || '40') / 100;
const BRL_PER_USD = parseFloat(process.env.BRL_PER_USD || '5.50');
const REFERRAL_BONUS_POINTS = 5000;
const REFERRAL_BONUS_BRL = REFERRAL_BONUS_POINTS / POINTS_PER_REAL;

app.set('trust proxy', 1);

/* ---------------- DB ---------------- */
async function initDb() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, photo TEXT,
        cpf_cnpj TEXT, pix_key TEXT, asaas_customer_id TEXT,
        points NUMERIC(14,0) DEFAULT 0,
        balance NUMERIC(14,2) DEFAULT 0,
        yield_total NUMERIC(14,2) DEFAULT 0,
        yield_strategy TEXT DEFAULT 'conservador',
        last_yield_at TIMESTAMPTZ DEFAULT NOW(),
        referred_by TEXT, referral_paid BOOLEAN DEFAULT FALSE, referral_count INT DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS transactions (
        id SERIAL PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        type TEXT NOT NULL, label TEXT NOT NULL, amount NUMERIC(14,2) NOT NULL,
        metadata JSONB, created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS goals (
        id SERIAL PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL, target NUMERIC(14,2) DEFAULT 0, balance NUMERIC(14,2) DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS yield_ledger (
        id SERIAL PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        strategy TEXT NOT NULL, gross_brl NUMERIC(14,4), user_brl NUMERIC(14,4),
        platform_brl NUMERIC(14,4), annual_rate NUMERIC(8,4), created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS yield_config (
        key TEXT PRIMARY KEY, value NUMERIC(14,6), updated_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS pix_charges (
        id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        amount NUMERIC(14,2) NOT NULL, status TEXT DEFAULT 'pending',
        qr_code TEXT, copy_paste TEXT, created_at TIMESTAMPTZ DEFAULT NOW(), paid_at TIMESTAMPTZ
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS platform_treasury (
        id INT PRIMARY KEY DEFAULT 1,
        brl_balance NUMERIC(14,2) DEFAULT 0,
        total_received_brl NUMERIC(14,2) DEFAULT 0,
        total_paid_out_brl NUMERIC(14,2) DEFAULT 0,
        total_referral_expense_brl NUMERIC(14,2) DEFAULT 0,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        CONSTRAINT single_treasury_row CHECK (id = 1)
      );
    `);
    await pool.query(`INSERT INTO platform_treasury (id, brl_balance) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;`);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS treasury_log (
        id SERIAL PRIMARY KEY, type TEXT NOT NULL, amount_brl NUMERIC(14,2) NOT NULL,
        description TEXT, metadata JSONB, created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS "session" (
        "sid" varchar NOT NULL COLLATE "default", "sess" json NOT NULL, "expire" timestamp(6) NOT NULL,
        CONSTRAINT "session_pkey" PRIMARY KEY ("sid")
      );
    `);
    for (const col of [
      'cpf_cnpj TEXT', 'pix_key TEXT', 'asaas_customer_id TEXT', 'points NUMERIC(14,0) DEFAULT 0',
      'balance NUMERIC(14,2) DEFAULT 0', 'yield_total NUMERIC(14,2) DEFAULT 0',
      "yield_strategy TEXT DEFAULT 'conservador'",
      'last_yield_at TIMESTAMPTZ DEFAULT NOW()', 'referred_by TEXT',
      'referral_paid BOOLEAN DEFAULT FALSE', 'referral_count INT DEFAULT 0'
    ]) {
      await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS ${col};`);
    }
    console.log('✅ Banco verificado.');
  } catch (err) {
    console.error('❌ DB init:', err);
  }
}
initDb();

/* ---------------- Middlewares ---------------- */
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '64kb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
app.use(cookieParser());
app.use(rateLimit({ windowMs: 60000, limit: 300 }));
app.use(session({
  store: new PgSession({ pool, tableName: 'session', createTableIfMissing: true }),
  name: 'sid', secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 7 * 24 * 3600 * 1000 }
}));

const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET || process.env.SESSION_SECRET,
  cookieName: 'rendayt-csrf',
  cookieOptions: { httpOnly: true, sameSite: 'lax', secure: IS_PROD },
  ignoredMethods: ['GET', 'HEAD', 'OPTIONS']
});
app.get('/api/csrf-token', (req, res) => res.json({ csrfToken: generateToken(req, res) }));
app.use((req, res, next) => {
  const exempt = [
    '/api/webhooks/asaas',
    '/api/webhooks/funding',
    '/api/cron/reconcile'
  ];
  if (req.path.startsWith('/api/postback') || exempt.includes(req.path)) return next();
  return doubleCsrfProtection(req, res, next);
});

/* ---------------- Auth ---------------- */
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: process.env.GOOGLE_CALLBACK_URL,
  proxy: true, pkce: true, state: true
}, async (accessToken, refreshToken, profile, done) => {
  try {
    const email = profile.emails?.[0]?.value;
    const existing = await pool.query('SELECT id FROM users WHERE id = $1', [profile.id]);
    if (existing.rows.length) return done(null, { id: profile.id });
    await pool.query(`INSERT INTO users (id,name,email,photo) VALUES ($1,$2,$3,$4)`,
      [profile.id, profile.displayName || 'Usuário', email, profile.photos?.[0]?.value || null]);
    return done(null, { id: profile.id });
  } catch (e) { done(e); }
}));
passport.serializeUser((u, done) => done(null, u.id));
passport.deserializeUser(async (id, done) => {
  const r = await pool.query('SELECT id, email FROM users WHERE id = $1', [id]);
  done(null, r.rows[0] ? { id: r.rows[0].id, email: r.rows[0].email } : false);
});
app.use(passport.initialize());
app.use(passport.session());

app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'], prompt: 'select_account' }));
app.get('/auth/google/callback', (req, res, next) => {
  if (req.query.ref) req.session.referralCode = req.query.ref;
  next();
}, passport.authenticate('google', { failureRedirect: '/?login=failed' }), async (req, res) => {
  try {
    if (req.session.referralCode && req.session.referralCode !== req.user.id) {
      await pool.query(`UPDATE users SET referred_by = $1 WHERE id = $2 AND referred_by IS NULL`,
        [req.session.referralCode, req.user.id]);
      req.session.referralCode = null;
    }
  } catch (e) {}
  res.redirect('/');
});
app.get('/logout', (req, res) => req.logout(() => req.session.destroy(() => res.redirect('/'))));

function auth(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated() && req.user) return next();
  return res.status(401).json({ error: 'Sessão expirada.' });
}
function adminOnly(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated() && req.user && req.user.email === process.env.ADMIN_EMAIL) return next();
  return res.status(403).json({ error: 'Acesso negado.' });
}

/* ---------------- Helpers postback ---------------- */
function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.ip || req.socket?.remoteAddress || '';
}
const CPX_ALLOWED_IPS = (process.env.CPX_ALLOWED_IPS || '157.90.97.92,2a01:4f8:d0a:30ff::2,::ffff:157.90.97.92')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

/* ---------------- /api/me ---------------- */
app.get('/api/me', auth, async (req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const uRes = await client.query('SELECT * FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    const u0 = uRes.rows[0];
    const acc = await yieldEngine.accrueForUser(client, u0);
    const uRes2 = await client.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    const u = uRes2.rows[0];
    const goals = await client.query('SELECT id,name,target,balance,created_at FROM goals WHERE user_id = $1 ORDER BY created_at ASC', [req.user.id]);
    const tx = await client.query(`SELECT type,label,amount,created_at AS date FROM transactions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 80`, [req.user.id]);
    await client.query('COMMIT');

    res.json({
      id: u.id, name: u.name, email: u.email, photo: u.photo,
      points: Number(u.points),
      balance: Number(u.balance),
      yieldTotal: Number(u.yield_total),
      yieldStrategy: u.yield_strategy || 'conservador',
      lastAccrual: acc,
      pixKey: u.pix_key, cpfCnpj: u.cpf_cnpj,
      goals: goals.rows,
      transactions: tx.rows,
      pointsPerReal: POINTS_PER_REAL,
      referralCount: u.referral_count || 0,
      isAdmin: u.email === process.env.ADMIN_EMAIL
    });
  } catch (e) {
    await client.query('ROLLBACK');
    next(e);
  } finally {
    client.release();
  }
});

/* ---------------- Estratégias ---------------- */
app.get('/api/invest/strategies', auth, async (req, res, next) => {
  try {
    const cfg = await yieldEngine.getConfig();
    const b = await yieldEngine.getBenchmarks(cfg);
    const list = Object.keys(yieldEngine.MIXES).map(id => ({
      id,
      name: id.charAt(0).toUpperCase() + id.slice(1),
      mix: yieldEngine.MIXES[id],
      blended_annual: yieldEngine.blendedAnnual(id, b)
    }));
    res.json({ benchmarks: b, strategies: list, spread: cfg.platform_yield_spread });
  } catch (e) { next(e); }
});

app.post('/api/invest/strategy', auth,
  body('id').isIn(['conservador', 'moderado', 'arrojado']),
  async (req, res, next) => {
    if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Estratégia inválida.' });
    try {
      await pool.query('UPDATE users SET yield_strategy = $1 WHERE id = $2', [req.body.id, req.user.id]);
      res.json({ ok: true, strategy: req.body.id });
    } catch (e) { next(e); }
  }
);

/* ---------------- Tasks ---------------- */
app.get('/api/tasks/available', auth, (req, res) => {
  const userId = req.user.id;
  const list = [];
  if (process.env.CPX_APP_ID) {
    list.push({
      id: 'cpx',
      name: 'CPX Research (Pesquisas)',
      url: `https://offers.cpx-research.com/index.php?app_id=${process.env.CPX_APP_ID}&ext_user_id=${userId}`
    });
  }
  if (process.env.BITLABS_TOKEN) list.push({ id: 'bitlabs', name: 'BitLabs', url: `https://web.bitlabs.ai/?token=${process.env.BITLABS_TOKEN}&user_id=${userId}` });
  if (process.env.THEOREM_TOKEN) list.push({ id: 'theorem', name: 'TheoremReach', url: `https://theoremreach.com/respondent_entry/direct?api_key=${process.env.THEOREM_TOKEN}&user_id=${userId}` });
  if (process.env.REVU_APP_ID) list.push({ id: 'revu', name: 'RevU (Ofertas Premium)', url: `https://revu.co/?app_id=${process.env.REVU_APP_ID}&user_id=${userId}` });
  if (process.env.ADGEM_TOKEN) list.push({ id: 'adgem', name: 'AdGem', url: `https://api.adgem.com/v1/wall?appid=${process.env.ADGEM_TOKEN}&playerid=${userId}` });
  if (process.env.AYET_TOKEN) list.push({ id: 'ayet', name: 'ayeT-Studios', url: `https://mobile.ayetstudios.com/offers/web_offerwall?external_user_id=${userId}&token=${process.env.AYET_TOKEN}` });
  if (process.env.ADGATE_APP_ID) list.push({ id: 'adgate', name: 'AdGate Media', url: `https://wall.adgaterewards.com/${process.env.ADGATE_APP_ID}/${userId}` });
  if (process.env.LOOTABLY_TOKEN) list.push({ id: 'lootably', name: 'Lootably', url: `https://wall.lootably.com/wall?uid=${userId}&token=${process.env.LOOTABLY_TOKEN}` });
  if (process.env.TOROX_APP_ID) list.push({ id: 'torox', name: 'Torox', url: `https://torox.io/?app_id=${process.env.TOROX_APP_ID}&user_id=${userId}` });
  res.json(list);
});

/* ---------------- Postback (GET e POST) ---------------- */
app.all('/api/postback/:network', async (req, res) => {
  const { network } = req.params;
  const params = { ...req.query, ...(req.body || {}) };
  const user_id = params.user_id || params.ext_user_id || params.subid_1;
  const trans_id = params.trans_id;
  const amount_usd = params.amount_usd;
  const status = params.status;
  const hash = params.hash || params.secure_hash;

  const secrets = {
    cpx: process.env.CPX_SECRET,
    bitlabs: process.env.BITLABS_SECRET,
    theorem: process.env.THEOREM_SECRET,
    revu: process.env.REVU_SECRET,
    adgem: process.env.ADGEM_SECRET,
    ayet: process.env.AYET_SECRET,
    adgate: process.env.ADGATE_SECRET,
    lootably: process.env.LOOTABLY_SECRET,
    torox: process.env.TOROX_SECRET
  };
  const secret = secrets[network];
  if (!secret) return res.status(400).send('Rede não configurada');

  // IP check para CPX (pode desligar com CPX_IP_CHECK=0)
  if (network === 'cpx' && process.env.CPX_IP_CHECK !== '0') {
    const ip = getClientIp(req);
    const isLocal = ip === '127.0.0.1' || ip === '::1';
    if (ip && !isLocal && !CPX_ALLOWED_IPS.includes(ip.toLowerCase())) {
      console.warn(`CPX postback bloqueado por IP: ${ip}`);
      return res.status(403).send('IP não autorizado');
    }
  }

  // Validação da assinatura
  let valid = false;
  if (network === 'cpx') {
    if (trans_id && hash && secret) {
      const expected = crypto.createHash('md5').update(`${trans_id}-${secret}`).digest('hex');
      valid = (String(hash).toLowerCase() === expected.toLowerCase());
    }
  } else if (network === 'bitlabs') {
    if (hash && secret) {
      const urlNoHash = req.originalUrl.split('&hash=')[0];
      valid = hash === crypto.createHmac('sha1', secret).update(urlNoHash).digest('hex');
    }
  } else {
    valid = !!hash;
  }

  if (!valid) {
    console.warn(`Postback inválido de ${network}: trans_id=${trans_id}`);
    return res.status(403).send('Assinatura inválida');
  }

  // Reversão (CPX status = 2)
  if (network === 'cpx' && String(status) === '2') {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const txRes = await client.query(
        `SELECT * FROM transactions WHERE metadata->>'trans_id' = $1 AND type = 'task' LIMIT 1 FOR UPDATE`,
        [trans_id]
      );
      if (txRes.rows.length) {
        const tx = txRes.rows[0];
        if (!(tx.metadata && tx.metadata.reversed)) {
          const pointsToReverse = Number(tx.amount);
          const platformReverse = Number(tx.metadata?.platform_brl ?? 0);
          await client.query(`UPDATE users SET points = GREATEST(points - $1, 0) WHERE id = $2`, [pointsToReverse, tx.user_id]);
          if (platformReverse > 0) {
            await client.query(`UPDATE platform_treasury SET total_received_brl = GREATEST(total_received_brl - $1, 0), updated_at = NOW() WHERE id = 1`, [platformReverse]);
          }
          await client.query(`UPDATE transactions SET metadata = metadata || '{"reversed":true}'::jsonb WHERE id = $1`, [tx.id]);
          await client.query(
            `INSERT INTO transactions (user_id, type, label, amount, metadata) VALUES ($1, 'task', $2, $3, $4)`,
            [tx.user_id, `Reversão ${network.toUpperCase()}`, -pointsToReverse, JSON.stringify({ network, trans_id, reversed: true })]
          );
          if (platformReverse > 0) {
            await client.query(
              `INSERT INTO treasury_log (type, amount_brl, description, metadata) VALUES ('reversal', $1, $2, $3)`,
              [-platformReverse, `Reversão ${network.toUpperCase()}`, JSON.stringify({ network, trans_id })]
            );
          }
        }
      }
      await client.query('COMMIT');
      return res.status(200).send('OK');
    } catch (e) {
      await client.query('ROLLBACK');
      console.error(e);
      return res.status(500).send('Internal Error');
    } finally { client.release(); }
  }

  // Crédito (status = 1)
  if (String(status) === '1' && user_id && amount_usd) {
    const amountUSD = parseFloat(amount_usd);
    if (isNaN(amountUSD) || amountUSD <= 0) return res.status(200).send('Ignored');

    const totalBRL = amountUSD * BRL_PER_USD;
    const userShareBRL = totalBRL * (1 - PLATFORM_FEE);
    const platformShareBRL = totalBRL * PLATFORM_FEE;
    const userPoints = Math.floor(userShareBRL * POINTS_PER_REAL);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const dup = await client.query(`SELECT id FROM transactions WHERE metadata->>'trans_id' = $1 AND type = 'task'`, [trans_id]);
      if (dup.rows.length) { await client.query('ROLLBACK'); return res.status(200).send('Duplicate'); }

      const uRes = await client.query('SELECT points, referred_by, referral_paid FROM users WHERE id = $1 FOR UPDATE', [user_id]);
      if (!uRes.rows.length) {
        await client.query('ROLLBACK');
        // Test postback da CPX ou usuário inválido: responde 200 para CPX considerar endpoint OK
        return res.status(200).send('OK');
      }
      const user = uRes.rows[0];

      await client.query('UPDATE users SET points = points + $1 WHERE id = $2', [userPoints, user_id]);
      await client.query(
        `INSERT INTO transactions (user_id,type,label,amount,metadata) VALUES ($1,'task',$2,$3,$4)`,
        [user_id, `Tarefa ${network.toUpperCase()}`, userPoints,
         JSON.stringify({ network, trans_id, amount_usd: amountUSD, user_brl: userShareBRL, platform_brl: platformShareBRL })]
      );

      await client.query('UPDATE platform_treasury SET total_received_brl = total_received_brl + $1, updated_at = NOW() WHERE id = 1', [platformShareBRL]);
      await client.query(
        `INSERT INTO treasury_log (type,amount_brl,description,metadata) VALUES ('revenue',$1,$2,$3)`,
        [platformShareBRL, `Receita ${network.toUpperCase()}`, JSON.stringify({ network, trans_id, amount_usd: amountUSD })]
      );

      if (user.referred_by && !user.referral_paid) {
        await client.query('UPDATE users SET points = points + $1, referral_count = referral_count + 1 WHERE id = $2', [REFERRAL_BONUS_POINTS, user.referred_by]);
        await client.query('UPDATE users SET referral_paid = true WHERE id = $1', [user_id]);
        await client.query(`INSERT INTO transactions (user_id,type,label,amount) VALUES ($1,'task',$2,$3)`,
          [user.referred_by, 'Bônus de Convite', REFERRAL_BONUS_POINTS]);
        await client.query('UPDATE platform_treasury SET total_referral_expense_brl = total_referral_expense_brl + $1, updated_at = NOW() WHERE id = 1', [REFERRAL_BONUS_BRL]);
        await client.query(`INSERT INTO treasury_log (type,amount_brl,description) VALUES ('referral_expense',$1,$2)`,
          [REFERRAL_BONUS_BRL, `Bônus de convite para ${user.referred_by}`]);
      }
      await client.query('COMMIT');
      console.log(`✅ Postback ${network}: user=${user_id} trans=${trans_id} USD=${amountUSD} pts=${userPoints}`);
      res.status(200).send('OK');
    } catch (e) {
      await client.query('ROLLBACK');
      console.error(e);
      res.status(500).send('Internal Error');
    } finally { client.release(); }
  } else {
    res.status(200).send('Ignored');
  }
});

/* ---------------- Converter pontos ---------------- */
app.post('/api/points/convert', auth, body('points').isInt({ min: 1 }).toInt(), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Pontos inválidos.' });
  const points = req.body.points;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const uRes = await client.query('SELECT points FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    if (Number(uRes.rows[0].points) < points) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Pontos insuficientes.' });
    }
    const real = points / POINTS_PER_REAL;
    await client.query('UPDATE users SET points = points - $1, balance = balance + $2 WHERE id = $3', [points, real, req.user.id]);
    await client.query(`INSERT INTO transactions (user_id,type,label,amount) VALUES ($1,'convert',$2,$3)`,
      [req.user.id, `Conversão de ${points} Rendayts`, real]);
    await client.query('COMMIT');
    res.json({ ok: true, converted_brl: real });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

/* ---------------- Pix depósito ---------------- */
app.post('/api/wallet/pix/charge', auth, body('amount').isFloat({ min: 5, max: 50000 }).toFloat(), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Valor inválido (mín R$ 5).' });
  if (!process.env.ASAAS_API_KEY) return res.status(503).json({ error: 'Asaas não configurado.' });
  const amount = Math.round(req.body.amount * 100) / 100;
  try {
    const uRes = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    const u = uRes.rows[0];
    let customerId = u.asaas_customer_id;
    if (!customerId) {
      const c = await asaas.createCustomer({ name: u.name, email: u.email, cpfCnpj: u.cpf_cnpj, externalReference: u.id });
      customerId = c.id;
      await pool.query('UPDATE users SET asaas_customer_id = $1 WHERE id = $2', [customerId, u.id]);
    }
    const charge = await asaas.createPixCharge({ customerId, amount, description: 'Depósito Rendayt', externalReference: `deposit:${u.id}:${Date.now()}` });
    await pool.query(`INSERT INTO pix_charges (id,user_id,amount,status,qr_code,copy_paste) VALUES ($1,$2,$3,'pending',$4,$5)`,
      [charge.chargeId, u.id, amount, charge.qrCodeImage, charge.copyPaste]);
    res.json({ ok: true, ...charge, amount });
  } catch (e) { console.error('Asaas:', e.message); next(e); }
});

app.post('/api/webhooks/asaas', async (req, res, next) => {
  try {
    if (!asaas.verifyWebhook(req.headers)) return res.status(401).json({ error: 'assinatura inválida' });
    const { event, payment } = req.body || {};
    if (!payment?.id) return res.sendStatus(200);
    if (event === 'PAYMENT_RECEIVED' || event === 'PAYMENT_CONFIRMED') {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const ch = await client.query(`SELECT * FROM pix_charges WHERE id = $1 AND status = 'pending' FOR UPDATE`, [payment.id]);
        if (ch.rows.length) {
          const c = ch.rows[0];
          await client.query(`UPDATE pix_charges SET status = 'paid', paid_at = NOW() WHERE id = $1`, [c.id]);
          await client.query('UPDATE users SET balance = balance + $1 WHERE id = $2', [c.amount, c.user_id]);
          await client.query('UPDATE platform_treasury SET brl_balance = brl_balance + $1, updated_at = NOW() WHERE id = 1', [c.amount]);
          await client.query(`INSERT INTO transactions (user_id,type,label,amount,metadata) VALUES ($1,'deposit',$2,$3,$4)`,
            [c.user_id, 'Depósito via Pix', c.amount, JSON.stringify({ chargeId: c.id })]);
          await client.query(`INSERT INTO treasury_log (type,amount_brl,description) VALUES ('deposit',$1,$2)`, [c.amount, `Depósito ${c.user_id}`]);
        }
        await client.query('COMMIT');
      } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
    }
    res.sendStatus(200);
  } catch (e) { next(e); }
});

/* ---------------- Webhook de aporte ---------------- */
app.post('/api/webhooks/funding', async (req, res) => {
  const token = req.headers['x-funding-token'] || req.query.token;
  if (!token || token !== process.env.FUNDING_WEBHOOK_TOKEN) return res.status(401).json({ error: 'unauthorized' });
  try {
    const amount = Number(req.body?.amount ?? req.query.amount);
    const description = req.body?.description || req.query.description || 'Aporte externo';
    await treasury.fundTreasury({ amount, description, type: 'funding_webhook', metadata: { source: 'webhook', body: req.body } });
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

/* ---------------- Reconciliação (cron) ---------------- */
app.post('/api/cron/reconcile', async (req, res) => {
  const token = req.headers['x-cron-token'] || req.query.token;
  if (!token || token !== process.env.CRON_TOKEN) return res.status(401).json({ error: 'unauthorized' });
  try {
    const r = await treasury.reconcileWithAsaas();
    res.json(r);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/* ---------------- Metas ---------------- */
app.post('/api/goals', auth,
  body('name').isString().trim().isLength({ min: 2, max: 60 }),
  body('target').optional().isFloat({ min: 0 }).toFloat(),
  async (req, res, next) => {
    if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Dados inválidos.' });
    try {
      const r = await pool.query(`INSERT INTO goals (user_id,name,target,balance) VALUES ($1,$2,$3,0) RETURNING id`,
        [req.user.id, req.body.name, req.body.target || 0]);
      res.json({ ok: true, id: r.rows[0].id });
    } catch (e) { next(e); }
  }
);

app.post('/api/goals/:id/deposit', auth, body('amount_brl').isFloat({ min: 0.01 }).toFloat(), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Valor inválido.' });
  const amount = Math.round(req.body.amount_brl * 100) / 100;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const gRes = await client.query('SELECT * FROM goals WHERE id = $1 AND user_id = $2 FOR UPDATE', [req.params.id, req.user.id]);
    if (!gRes.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Meta não encontrada.' }); }
    const uRes = await client.query('SELECT balance FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    if (Number(uRes.rows[0].balance) < amount) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Saldo insuficiente.' }); }
    await client.query('UPDATE users SET balance = balance - $1 WHERE id = $2', [amount, req.user.id]);
    await client.query('UPDATE goals SET balance = balance + $1 WHERE id = $2', [amount, req.params.id]);
    await client.query(`INSERT INTO transactions (user_id,type,label,amount) VALUES ($1,'goal',$2,$3)`,
      [req.user.id, `Aporte em meta: ${gRes.rows[0].name}`, -amount]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

app.post('/api/goals/:id/withdraw', auth, body('amount_brl').isFloat({ min: 0.01 }).toFloat(), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Valor inválido.' });
  const amount = Math.round(req.body.amount_brl * 100) / 100;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const gRes = await client.query('SELECT * FROM goals WHERE id = $1 AND user_id = $2 FOR UPDATE', [req.params.id, req.user.id]);
    if (!gRes.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Meta não encontrada.' }); }
    if (Number(gRes.rows[0].balance) < amount) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Saldo da meta insuficiente.' }); }
    await client.query('UPDATE goals SET balance = balance - $1 WHERE id = $2', [amount, req.params.id]);
    await client.query('UPDATE users SET balance = balance + $1 WHERE id = $2', [amount, req.user.id]);
    await client.query(`INSERT INTO transactions (user_id,type,label,amount) VALUES ($1,'goal',$2,$3)`,
      [req.user.id, `Resgate da meta: ${gRes.rows[0].name}`, amount]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

/* ---------------- Saque ---------------- */
app.post('/api/withdraw', auth,
  body('amount_brl').isFloat({ min: MIN_WITHDRAW_BRL }).toFloat(),
  body('pixKey').isString().trim().isLength({ min: 3 }),
  async (req, res, next) => {
    if (!validationResult(req).isEmpty()) return res.status(400).json({ error: `Valor inválido (mín R$ ${MIN_WITHDRAW_BRL}).` });
    const amount = Math.round(req.body.amount_brl * 100) / 100;
    const pixKey = req.body.pixKey;
    const client = await pool.connect();
    let txId = null;
    let user = null;
    try {
      await client.query('BEGIN');
      const uRes = await client.query('SELECT * FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
      user = uRes.rows[0];
      if (!user.cpf_cnpj) { await client.query('ROLLBACK'); client.release(); return res.status(400).json({ error: 'Cadastre seu CPF antes de sacar.' }); }
      if (Number(user.balance) < amount) { await client.query('ROLLBACK'); client.release(); return res.status(400).json({ error: 'Saldo insuficiente.' }); }
      const tRes = await client.query('SELECT * FROM platform_treasury WHERE id = 1 FOR UPDATE');
      if (Number(tRes.rows[0].brl_balance) < amount) {
        await client.query('ROLLBACK'); client.release();
        return res.status(400).json({ error: 'Saque temporariamente indisponível. Aguardando repasse do anunciante.' });
      }
      await client.query('UPDATE users SET balance = balance - $1, pix_key = $2 WHERE id = $3', [amount, pixKey, req.user.id]);
      await client.query('UPDATE platform_treasury SET brl_balance = brl_balance - $1, total_paid_out_brl = total_paid_out_brl + $1, updated_at = NOW() WHERE id = 1', [amount]);
      const tx = await client.query(`INSERT INTO transactions (user_id,type,label,amount,metadata) VALUES ($1,'withdraw',$2,$3,$4) RETURNING id`,
        [req.user.id, `Saque Pix R$ ${amount.toFixed(2)}`, -amount, JSON.stringify({ pixKey, status: 'pending' })]);
      txId = tx.rows[0].id;
      await client.query('COMMIT');
      client.release();
    } catch (e) {
      await client.query('ROLLBACK'); client.release(); return next(e);
    }

    try {
      const transfer = await asaas.createTransfer({ amount, pixKey, name: user.name, cpfCnpj: user.cpf_cnpj });
      await pool.query(`UPDATE transactions SET metadata = metadata || $1::jsonb WHERE id = $2`,
        [JSON.stringify({ status: 'completed', transferId: transfer.id }), txId]);
      res.json({ ok: true, message: 'Saque enviado!', transferId: transfer.id });
    } catch (asaasErr) {
      const comp = await pool.connect();
      try {
        await comp.query('BEGIN');
        await comp.query('UPDATE users SET balance = balance + $1 WHERE id = $2', [amount, req.user.id]);
        await comp.query('UPDATE platform_treasury SET brl_balance = brl_balance + $1, total_paid_out_brl = total_paid_out_brl - $1, updated_at = NOW() WHERE id = 1', [amount]);
        await comp.query(`UPDATE transactions SET metadata = metadata || '{"status":"failed"}'::jsonb WHERE id = $1`, [txId]);
        await comp.query('COMMIT');
      } catch (e) { await comp.query('ROLLBACK'); } finally { comp.release(); }
      console.error('Asaas erro:', asaasErr);
      res.status(500).json({ error: 'Erro ao processar saque. Tente novamente.' });
    }
  }
);

/* ---------------- Perfil ---------------- */
app.post('/api/profile/cpf', auth, body('cpf').isString().trim().isLength({ min: 11, max: 18 }), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'CPF inválido' });
  try { await pool.query('UPDATE users SET cpf_cnpj = $1 WHERE id = $2', [req.body.cpf, req.user.id]); res.json({ ok: true }); } catch (e) { next(e); }
});

/* ---------------- Admin ---------------- */
app.get('/api/admin/treasury', adminOnly, async (req, res, next) => {
  try {
    const t = await pool.query('SELECT * FROM platform_treasury WHERE id = 1');
    const ub = await pool.query('SELECT COALESCE(SUM(balance),0) AS s FROM users');
    const gb = await pool.query('SELECT COALESCE(SUM(balance),0) AS s FROM goals');
    const pts = await pool.query('SELECT COALESCE(SUM(points),0) AS s FROM users');
    const yl = await pool.query(`SELECT COALESCE(SUM(user_brl),0) AS u, COALESCE(SUM(platform_brl),0) AS p FROM yield_ledger`);
    res.json({
      treasury: t.rows[0],
      liabilities: {
        users_balance: Number(ub.rows[0].s),
        goals_balance: Number(gb.rows[0].s),
        points_total: Number(pts.rows[0].s),
        points_liability_brl: Number(pts.rows[0].s) / POINTS_PER_REAL
      },
      yield: {
        user_gain_total: Number(yl.rows[0].u),
        platform_spread_total: Number(yl.rows[0].p)
      },
      config: { POINTS_PER_REAL, PLATFORM_FEE, BRL_PER_USD, YIELD_MODE: process.env.YIELD_MODE || 'mock' }
    });
  } catch (e) { next(e); }
});

app.post('/api/admin/treasury/fund', adminOnly, body('amount_brl').isFloat({ min: 0.01 }).toFloat(), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Valor inválido.' });
  try {
    const amount = Math.round(req.body.amount_brl * 100) / 100;
    await treasury.fundTreasury({ amount, description: req.body.description || 'Aporte manual (admin)', type: 'funding_manual' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.post('/api/admin/treasury/withdraw-profit', adminOnly, body('amount_brl').isFloat({ min: 0.01 }).toFloat(), async (req, res, next) => {
  if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Valor inválido.' });
  const amount = Math.round(req.body.amount_brl * 100) / 100;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const t = await client.query('SELECT brl_balance FROM platform_treasury WHERE id = 1 FOR UPDATE');
    if (Number(t.rows[0].brl_balance) < amount) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Saldo insuficiente.' }); }
    await client.query('UPDATE platform_treasury SET brl_balance = brl_balance - $1, updated_at = NOW() WHERE id = 1', [amount]);
    await client.query(`INSERT INTO treasury_log (type,amount_brl,description) VALUES ('profit_withdrawal',$1,$2)`, [-amount, req.body.description || 'Retirada de lucro']);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

app.get('/api/admin/users', adminOnly, async (req, res, next) => {
  try {
    const r = await pool.query('SELECT id,name,email,points,balance,yield_total,yield_strategy,created_at FROM users ORDER BY created_at DESC LIMIT 200');
    res.json({ users: r.rows });
  } catch (e) { next(e); }
});

app.get('/api/admin/yield/config', adminOnly, async (req, res, next) => {
  try {
    const cfg = await yieldEngine.getConfig();
    const b = await yieldEngine.getBenchmarks(cfg);
    res.json({ config: cfg, benchmarks: b });
  } catch (e) { next(e); }
});

app.post('/api/admin/yield/config', adminOnly,
  body('key').isString().trim(),
  body('value').isFloat(),
  async (req, res, next) => {
    if (!validationResult(req).isEmpty()) return res.status(400).json({ error: 'Dados inválidos.' });
    try { await yieldEngine.setConfig(req.body.key, req.body.value); res.json({ ok: true }); } catch (e) { next(e); }
  }
);

app.post('/api/admin/yield/run', adminOnly, async (req, res, next) => {
  const client = await pool.connect();
  try {
    const usersRes = await client.query('SELECT id FROM users');
    let processed = 0;
    for (const row of usersRes.rows) {
      try {
        await client.query('BEGIN');
        const uRes = await client.query('SELECT * FROM users WHERE id = $1 FOR UPDATE', [row.id]);
        await yieldEngine.accrueForUser(client, uRes.rows[0]);
        await client.query('COMMIT');
        processed++;
      } catch (e) { await client.query('ROLLBACK'); console.error('yield user', row.id, e.message); }
    }
    res.json({ ok: true, processed });
  } catch (e) { next(e); } finally { client.release(); }
});

/* ---------------- Healthcheck ---------------- */
app.get('/healthz', async (req, res) => {
  try { await pool.query('SELECT 1'); res.json({ status: 'ok', db: 'up' }); }
  catch { res.status(503).json({ status: 'down' }); }
});

/* ---------------- Erros + Static ---------------- */
app.use((err, req, res, next) => {
  console.error('ERRO:', err);
  res.status(err.status || 500).json({ error: err.message || 'Erro interno.' });
});
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, '0.0.0.0', () => console.log(`Rendayt 13.0 rodando na porta ${PORT}`));

if (process.env.RECONCILE_ENABLED === '1') {
  const min = parseInt(process.env.RECONCILE_INTERVAL_MINUTES || '60', 10);
  setInterval(() => {
    treasury.reconcileWithAsaas().catch(err => console.error('reconcile:', err.message));
  }, min * 60 * 1000);
}
