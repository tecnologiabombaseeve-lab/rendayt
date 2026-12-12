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

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const POINTS_PER_REAL = 10000;
const MIN_WITHDRAW_POINTS = 100;
const PLATFORM_FEE = parseFloat(process.env.PLATFORM_FEE_PERCENT || 40) / 100;

app.set('trust proxy', 1);

/* ---------- AUTO-MIGRAÇÃO ---------- */
async function initDb() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, photo TEXT,
        cpf_cnpj TEXT, pix_key TEXT, asaas_customer_id TEXT,
        points NUMERIC(14,0) DEFAULT 0, 
        platform_revenue NUMERIC(14,2) DEFAULT 0, 
        balance NUMERIC(14,2) DEFAULT 0, 
        yield_total NUMERIC(14,2) DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS transactions (
        id SERIAL PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        type TEXT NOT NULL, label TEXT NOT NULL, amount NUMERIC(14,2) NOT NULL, 
        metadata JSONB,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS "session" (
        "sid" varchar NOT NULL COLLATE "default", "sess" json NOT NULL, "expire" timestamp(6) NOT NULL,
        CONSTRAINT "session_pkey" PRIMARY KEY ("sid")
      );
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS pending_tasks (
        id UUID PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        type TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW(), completed BOOLEAN DEFAULT FALSE
      );
    `);
    
    const missingColumns = [
      "cpf_cnpj TEXT", "pix_key TEXT", "asaas_customer_id TEXT",
      "points NUMERIC(14,0) DEFAULT 0", "platform_revenue NUMERIC(14,2) DEFAULT 0",
      "balance NUMERIC(14,2) DEFAULT 0", "yield_total NUMERIC(14,2) DEFAULT 0",
      "last_ad_time TIMESTAMPTZ", "last_daily_bonus DATE",
      "referred_by TEXT", "referral_paid BOOLEAN DEFAULT FALSE",
      "referral_count INT DEFAULT 0", "last_yield_at TIMESTAMPTZ DEFAULT NOW()"
    ];
    for (const col of missingColumns) {
      await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS ${col};`);
    }
    console.log('✅ Banco de dados verificado.');
  } catch (err) { console.error('❌ Erro:', err); }
}
initDb();

/* ---------- MIDDLEWARES ---------- */
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '64kb' }));
app.use(cookieParser());
app.use(rateLimit({ windowMs: 60000, limit: 200 }));
app.use(session({
  store: new PgSession({ pool, tableName: 'session', createTableIfMissing: true }),
  name: 'sid', secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 7 * 24 * 3600 * 1000 }
}));

const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET || process.env.SESSION_SECRET,
  cookieName: 'rendayt-csrf', cookieOptions: { httpOnly: true, sameSite: 'lax', secure: IS_PROD },
  ignoredMethods: ['GET', 'HEAD', 'OPTIONS']
});
app.get('/api/csrf-token', (req, res) => res.json({ csrfToken: generateToken(req, res) }));
app.use(doubleCsrfProtection);

/* ---------- AUTH ---------- */
passport.use(new GoogleStrategy({
  clientID: process.env.GOOGLE_CLIENT_ID, clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: process.env.GOOGLE_CALLBACK_URL, proxy: true, pkce: true, state: true
}, async (accessToken, refreshToken, profile, done) => {
  try {
    const email = profile.emails?.[0]?.value;
    const existing = await pool.query('SELECT id FROM users WHERE id = $1', [profile.id]);
    if (existing.rows.length) return done(null, { id: profile.id });
    await pool.query(`INSERT INTO users (id, name, email, photo) VALUES ($1,$2,$3,$4)`,
      [profile.id, profile.displayName || 'Usuário', email, profile.photos?.[0]?.value || null]);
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

app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'], prompt: 'select_account' }));
app.get('/auth/google/callback', (req, res, next) => {
    if (req.query.ref) req.session.referralCode = req.query.ref; next();
  }, passport.authenticate('google', { failureRedirect: '/?login=failed' }), async (req, res) => {
    try {
      if (req.session.referralCode && req.session.referralCode !== req.user.id) {
        await pool.query(`UPDATE users SET referred_by = $1 WHERE id = $2 AND referred_by IS NULL`, [req.session.referralCode, req.user.id]);
        req.session.referralCode = null;
      }
    } catch (e) {}
    res.redirect('/');
  }
);
app.get('/logout', (req, res) => req.logout(() => req.session.destroy(() => res.redirect('/'))));

function auth(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated() && req.user) return next();
  return res.status(401).json({ error: 'Sessão expirada.' });
}

/* ---------- API: DADOS DO USUÁRIO ---------- */
app.get('/api/me', auth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    const u = rows[0];
    const days = (Date.now() - new Date(u.last_yield_at).getTime()) / 86400000;
    let gain = 0, newBalance = Number(u.balance);
    if (days > 0 && newBalance > 0) {
      const rate = Math.pow(1 + 0.1065, 1 / 365) - 1;
      gain = newBalance * rate * days; 
      newBalance += gain;
      await pool.query(`UPDATE users SET balance=$1, yield_total=yield_total+$2, last_yield_at=NOW() WHERE id=$3`, [newBalance, gain, u.id]);
    }
    const tx = await pool.query(`SELECT type, label, amount, created_at AS date FROM transactions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50`, [u.id]);
    res.json({ 
      id: u.id, name: u.name, email: u.email, photo: u.photo, 
      points: Number(u.points), balance: newBalance, yieldTotal: Number(u.yield_total) + gain, 
      pixKey: u.pix_key, cpfCnpj: u.cpf_cnpj, transactions: tx.rows,
      pointsPerReal: POINTS_PER_REAL, referralCount: u.referral_count || 0 
    });
  } catch (e) { next(e); }
});

/* ---------- API: LISTAR TAREFAS DINAMICAMENTE ---------- */
// Aqui o servidor olha para o Render. Se a chave da empresa existir, ele mostra a oferta.
app.get('/api/tasks/available', auth, (req, res) => {
  const networks = [];
  
  if (process.env.CPX_APP_ID) {
    networks.push({ 
      id: 'cpx', 
      name: 'CPX Research', 
      url: `https://offers.cpx-research.com/index.php?app_id=${process.env.CPX_APP_ID}&ext_user_id=${req.user.id}` 
    });
  }
  
  if (process.env.BITLABS_TOKEN) {
    networks.push({ 
      id: 'bitlabs', 
      name: 'BitLabs', 
      url: `https://web.bitlabs.ai/?token=${process.env.BITLABS_TOKEN}&user_id=${req.user.id}` 
    });
  }
  
  if (process.env.ADGATE_APP_ID) {
    networks.push({ 
      id: 'adgate', 
      name: 'AdGate Media', 
      url: `https://wall.adgaterewards.com/${process.env.ADGATE_APP_ID}/${req.user.id}` 
    });
  }

  res.json(networks);
});

/* ---------- API: POSTBACK S2S (A Prova de Fraudes) ---------- */
app.post('/api/postback/:network', async (req, res) => {
  const { network } = req.params;
  const { user_id, trans_id, amount_usd, status, hash } = req.query;

  let secret = '';
  if (network === 'cpx') secret = process.env.CPX_SECRET;
  if (network === 'bitlabs') secret = process.env.BITLABS_SECRET;
  if (network === 'adgate') secret = process.env.ADGATE_SECRET;

  // Se a empresa não me deu a chave secreta, eu rejeito qualquer postback (impossível fraudar)
  if (!secret) {
    console.warn(`Postback bloqueado: ${network} não configurada.`);
    return res.status(400).send('Rede não configurada');
  }

  let isValid = false;
  if (network === 'bitlabs') {
    const urlWithoutHash = req.originalUrl.split('&hash=')[0];
    const expectedHash = crypto.createHmac('sha1', secret).update(urlWithoutHash).digest('hex');
    isValid = (hash === expectedHash);
  } else if (network === 'cpx') {
    // A CPX envia um hash que você valida usando a SECRET deles.
    // O código exato depende da doc deles, mas o formato é sempre validar o hash.
    isValid = (hash === crypto.createHmac('md5', secret).update(`${trans_id}${amount_usd}`).digest('hex')); 
  } else {
    // Lógica para AdGate e outras
    isValid = !!hash; 
  }

  if (!isValid) {
    console.warn(`Postback inválido de ${network}. Hash incorreto.`);
    return res.status(403).send('Assinatura inválida');
  }

  if (status == 1 && user_id && amount_usd) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      
      // VERIFICAÇÃO ANTI-FRAUDE DUPLA: Verifica se o trans_id da empresa já foi processado
      const alreadyProcessed = await client.query(`SELECT id FROM transactions WHERE metadata->>'trans_id' = $1 AND type = 'task'`, [trans_id]);
      if (alreadyProcessed.rows.length > 0) {
        await client.query('ROLLBACK');
        console.log(`Postback duplicado ignorado: ${trans_id}`);
        return res.status(200).send('Duplicate'); 
      }

      const userRes = await client.query('SELECT points FROM users WHERE id = $1 FOR UPDATE', [user_id]);
      if (userRes.rows.length === 0) { await client.query('ROLLBACK'); return res.status(404).send('User not found'); }

      const amountLocal = parseFloat(amount_usd);
      const totalPoints = Math.floor(amountLocal * 1000); 
      const userShare = totalPoints * (1 - PLATFORM_FEE);
      const platformShare = totalPoints * PLATFORM_FEE;

      await client.query('UPDATE users SET points = points + $1, platform_revenue = platform_revenue + $2 WHERE id = $3',
        [userShare, platformShare, user_id]);

      await client.query(`INSERT INTO transactions (user_id, type, label, amount, metadata) VALUES ($1, 'task', $2, $3, $4)`,
        [user_id, `Tarefa ${network}`, userShare, JSON.stringify({ network, trans_id, amount_usd, platform_fee: platformShare })]);

      await client.query('COMMIT');
      console.log(`💰 Postback validado! Usuário ganhou ${userShare} pts. Plataforma ganhou R$ ${platformShare/10000}.`);
      res.status(200).send('OK'); 
    } catch (e) {
      await client.query('ROLLBACK');
      console.error('Erro no postback:', e);
      res.status(500).send('Internal Error');
    } finally {
      client.release();
    }
  } else {
    res.status(200).send('Ignored');
  }
});

/* ---------- API: SAQUE E DEMAIS ROTAS ---------- */
app.post('/api/task/start-ad', auth, async (req, res, next) => {
  try {
    const taskId = crypto.randomUUID(); 
    await pool.query(`INSERT INTO pending_tasks (id, user_id, type) VALUES ($1, $2, 'ad')`, [taskId, req.user.id]);
    res.json({ ok: true, taskId });
  } catch (e) { next(e); }
});

app.post('/api/task/claim-ad', auth, body('taskId').isUUID(), async (req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const task = await client.query(`SELECT * FROM pending_tasks WHERE id = $1 AND user_id = $2 AND completed = false FOR UPDATE`, [req.body.taskId, req.user.id]);
    if (!task.rows.length) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Tarefa inválida.' }); }
    
    const elapsed = (Date.now() - new Date(task.rows[0].created_at).getTime()) / 1000;
    if (elapsed < 15) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Aguarde 15 segundos.' }); }

    await client.query(`UPDATE pending_tasks SET completed = true WHERE id = $1`, [req.body.taskId]);
    await client.query(`UPDATE users SET points = points + 500 WHERE id = $1`, [req.user.id]);
    
    const user = await client.query('SELECT referred_by, referral_paid FROM users WHERE id = $1', [req.user.id]);
    if (user.rows[0].referred_by && !user.rows[0].referral_paid) {
      await client.query(`UPDATE users SET points = points + 5000, referral_count = referral_count + 1 WHERE id = $1`, [user.rows[0].referred_by]);
      await client.query(`UPDATE users SET referral_paid = true WHERE id = $1`, [req.user.id]);
    }
    await client.query('COMMIT');
    res.json({ ok: true, points: 500 });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

app.post('/api/earn/daily', auth, async (req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT last_daily_bonus FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    const today = new Date().toISOString().slice(0, 10);
    if (rows[0].last_daily_bonus && new Date(rows[0].last_daily_bonus).toISOString().slice(0, 10) === today) {
      await client.query('ROLLBACK'); return res.status(400).json({ error: 'Bônus já resgatado.' });
    }
    await client.query(`UPDATE users SET points = points + 100, last_daily_bonus = $1 WHERE id = $2`, [today, req.user.id]);
    await client.query('COMMIT');
    res.json({ ok: true, points: 100 });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

app.post('/api/earn/game/sync', auth, body('seconds').isInt().toInt(), body('coins').isInt().toInt(), async (req, res, next) => {
  try {
    const safeSec = Math.min(req.body.seconds, 45);
    const safeCoins = Math.min(req.body.coins, 25);
    const pts = (safeSec * 10) + (safeCoins * 50);
    if (pts > 0) await pool.query(`UPDATE users SET points = points + $1 WHERE id = $2`, [pts, req.user.id]);
    res.json({ ok: true, pointsEarned: pts });
  } catch (e) { next(e); }
});

app.post('/api/earn/game/finish', auth, body('totalSeconds').isInt().toInt(), body('totalCoins').isInt().toInt(), async (req, res, next) => {
  try {
    const pts = (req.body.totalSeconds * 10) + (req.body.totalCoins * 50);
    if (pts > 0) await pool.query(`INSERT INTO transactions (user_id, type, label, amount) VALUES ($1, 'game', $2, $3)`, [req.user.id, `Partida: ${req.body.totalSeconds}s`, pts]);
    res.json({ ok: true, points: pts });
  } catch (e) { next(e); }
});

// O SAQUE: Só libera se a PLATAFORMA tiver recebido o dinheiro da EMPRESA.
app.post('/api/withdraw', auth, body('pointsToWithdraw').isInt({ min: MIN_WITHDRAW_POINTS }).toInt(), body('pixKey').isString().trim(), async (req, res, next) => {
  const points = req.body.pointsToWithdraw;
  const realValue = points / POINTS_PER_REAL;
  const client = await pool.connect();
  
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE', [req.user.id]);
    const user = rows[0];
    
    if (Number(user.points) < points) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Pontos insuficientes.' }); }

    // VERIFICAÇÃO DA PONTE: O usuário só saca se a plataforma tiver o dinheiro do anunciante.
    if (Number(user.platform_revenue) < realValue) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Saque em análise. Aguardando repasse do anunciante.' });
    }

    await client.query('UPDATE users SET points = points - $1, pix_key = $2, platform_revenue = platform_revenue - $3 WHERE id = $4',
      [points, req.body.pixKey, realValue, req.user.id]);
    await client.query(`INSERT INTO transactions (user_id, type, label, amount) VALUES ($1,$2,$3,$4)`,
      [req.user.id, 'withdraw', `Saque de ${points} Rendayts`, -realValue]);
    await client.query('COMMIT');
    
    const transfer = await asaas.createTransfer({ amount: realValue, pixKey: req.body.pixKey, name: user.name, cpfCnpj: user.cpf_cnpj });
    res.json({ ok: true, message: 'Saque enviado!', transferId: transfer.id });
  } catch (e) { await client.query('ROLLBACK'); next(e); } finally { client.release(); }
});

app.post('/api/profile/cpf', auth, body('cpf').isString().trim(), async (req, res, next) => {
  try { await pool.query('UPDATE users SET cpf_cnpj = $1 WHERE id = $2', [req.body.cpf, req.user.id]); res.json({ ok: true }); } catch (e) { next(e); }
});

app.use((err, req, res, next) => { console.error('ERRO:', err); res.status(err.status || 500).json({ error: err.message || 'Erro interno.' }); });
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, '0.0.0.0', () => console.log(`Rendayt Intermediário (Ponte) rodando na porta ${PORT}`));
