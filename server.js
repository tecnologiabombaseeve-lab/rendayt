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

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// REGRAS DE NEGÓCIO
const POINTS_PER_AD = 500;
const POINTS_DAILY_BONUS = 100;
const POINTS_REFERRAL_BONUS = 5000;
const POINTS_PER_REAL = 10000; // 10.000 pts = R$ 1,00
const COOLDOWN_AD = 15; 

app.set('trust proxy', 1);

/* ---------- BANCO DE DADOS ---------- */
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
      points NUMERIC(14,0) DEFAULT 0, 
      balance NUMERIC(14,2) DEFAULT 0, 
      yield_total NUMERIC(14,2) DEFAULT 0,
      last_ad_time TIMESTAMPTZ, 
      last_daily_bonus DATE, 
      referred_by TEXT, 
      referral_paid BOOLEAN DEFAULT FALSE,
      referral_count INT DEFAULT 0, 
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
      created_at TIMESTAMPTZ DEFAULT NOW()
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

/* ---------- SEGURANÇA E MIDDLEWARES ---------- */
app.use(helmet({ contentSecurityPolicy: false })); // Desativado para permitir o AdSense
app.use(express.json({ limit: '64kb' }));
app.use(rateLimit({ windowMs: 60000, limit: 200 }));

app.use(session({
  store: new PgSession({ pool, tableName: 'session', createTableIfMissing: false }),
  name: 'sid', secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, rolling: true,
  cookie: { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 7 * 24 * 3600 * 1000 }
}));

const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET || process.env.SESSION_SECRET,
  cookieName: '__Host-csrf', ignoredMethods: ['GET', 'HEAD', 'OPTIONS']
});
app.get('/api/csrf-token', (req, res) => res.json({ csrfToken: generateToken(req, res) }));
app.use(doubleCsrfProtection);

/* ---------- AUTENTICAÇÃO ---------- */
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

/* ---------- ROTAS DE LOGIN ---------- */
app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'], prompt: 'select_account' }));

app.get('/auth/google/callback', (req, res, next) => {
    if (req.query.ref) req.session.referralCode = req.query.ref; 
    next();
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
  return res.status(401).json({ error: 'Sessão expirada. Faça login novamente.' });
}

/* ---------- API: DADOS DO USUÁRIO ---------- */
app.get('/api/me', auth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    const u = rows[0];
    
    // Calcula o rendimento do saldo real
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

/* ---------- API: ANÚNCIO ---------- */
app.post('/api/earn/ad', auth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    const u = rows[0];
    
    if (Date.now() - new Date(u.last_ad_time || 0).getTime() < COOLDOWN_AD * 1000) {
      return res.status(400).json({ error: `Aguarde ${COOLDOWN_AD} segundos para o próximo anúncio.` });
    }

    await pool.query(`UPDATE users SET points = points + $1, last_ad_time = NOW() WHERE id = $2`, [POINTS_PER_AD, req.user.id]);
    
    // Se o usuário foi convidado e é o primeiro anúncio dele, paga o padrinho
    if (u.referred_by && !u.referral_paid) {
      await pool.query(`UPDATE users SET points = points + $1, referral_count = referral_count + 1 WHERE id = $2`, [POINTS_REFERRAL_BONUS, u.referred_by]);
      await pool.query(`UPDATE users SET referral_paid = TRUE WHERE id = $1`, [u.id]);
    }
    
    res.json({ ok: true, points: POINTS_PER_AD });
  } catch (e) { next(e); }
});

/* ---------- API: JOGO (Sync e Finalização) ---------- */
app.post('/api/earn/game/sync', auth, body('seconds').isInt().toInt(), body('coins').isInt().toInt(), async (req, res, next) => {
  try {
    // Trava de segurança: O frontend envia a cada 30s, então aceitamos no máximo 45s por sync.
    const safeSec = Math.min(req.body.seconds, 45);
    const safeCoins = Math.min(req.body.coins, 25);
    const pts = (safeSec * 10) + (safeCoins * 50);
    
    if (pts > 0) {
      await pool.query(`UPDATE users SET points = points + $1 WHERE id = $2`, [pts, req.user.id]);
    }
    res.json({ ok: true, pointsEarned: pts });
  } catch (e) { next(e); }
});

app.post('/api/earn/game/finish', auth, body('totalSeconds').isInt().toInt(), body('totalCoins').isInt().toInt(), async (req, res, next) => {
  try {
    const pts = (req.body.totalSeconds * 10) + (req.body.totalCoins * 50);
    if (pts > 0) {
      await pool.query(`INSERT INTO transactions (user_id, type, label, amount) VALUES ($1, 'game', $2, $3)`,
        [req.user.id, `Partida: ${req.body.totalSeconds}s e ${req.body.totalCoins} moedas`, pts]);
    }
    res.json({ ok: true, points: pts });
  } catch (e) { next(e); }
});

/* ---------- API: BÔNUS DIÁRIO ---------- */
app.post('/api/earn/daily', auth, async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT last_daily_bonus FROM users WHERE id = $1', [req.user.id]);
    const today = new Date().toISOString().slice(0, 10);
    
    if (rows[0].last_daily_bonus && new Date(rows[0].last_daily_bonus).toISOString().slice(0, 10) === today) {
      return res.status(400).json({ error: 'Você já resgatou o bônus de hoje. Volte amanhã.' });
    }
    
    await pool.query(`UPDATE users SET points = points + $1, last_daily_bonus = $2 WHERE id = $3`, [POINTS_DAILY_BONUS, today, req.user.id]);
    res.json({ ok: true, points: POINTS_DAILY_BONUS });
  } catch (e) { next(e); }
});

/* ---------- API: SAQUE VIA PIX ---------- */
app.post('/api/withdraw', auth, body('pointsToWithdraw').isInt({ min: POINTS_PER_REAL }).toInt(), body('pixKey').isString().trim(), async (req, res, next) => {
  const points = req.body.pointsToWithdraw;
  const realValue = points / POINTS_PER_REAL;
  const client = await pool.connect();
  
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT * FROM users WHERE id=$1 FOR UPDATE', [req.user.id]);
    
    if (Number(rows[0].points) < points) { 
      await client.query('ROLLBACK'); 
      return res.status(400).json({ error: 'Pontos insuficientes.' }); 
    }
    
    // Desconta os pontos e salva a chave pix
    await client.query('UPDATE users SET points = points - $1, pix_key = $2 WHERE id = $3', [points, req.body.pixKey, req.user.id]);
    await client.query(`INSERT INTO transactions (user_id, type, label, amount) VALUES ($1,$2,$3,$4)`,
      [req.user.id, 'withdraw', `Saque de ${points} Rendayts`, -realValue]);
      
    await client.query('COMMIT');
    
    // Chama a API real do Asaas para enviar o dinheiro
    const transfer = await asaas.createTransfer({ 
      amount: realValue, pixKey: req.body.pixKey, name: rows[0].name, cpfCnpj: rows[0].cpf_cnpj 
    });
    
    res.json({ ok: true, message: 'Saque enviado com sucesso!', transferId: transfer.id });
  } catch (e) { 
    await client.query('ROLLBACK'); 
    next(e); 
  } finally { 
    client.release(); 
  }
});

/* ---------- API: SALVAR CPF ---------- */
app.post('/api/profile/cpf', auth, body('cpf').isString().trim(), async (req, res, next) => {
  try {
    await pool.query('UPDATE users SET cpf_cnpj = $1 WHERE id = $2', [req.body.cpf, req.user.id]);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

/* ---------- O ESCUDO ANTI-ERRO (Sempre retorna JSON) ---------- */
app.use((err, req, res, next) => {
  console.error('ERRO NO SERVIDOR:', err);
  res.status(err.status || 500).json({ error: err.message || 'Erro interno no servidor. Tente novamente.' });
});

/* ---------- ARQUIVOS ESTÁTICOS ---------- */
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, '0.0.0.0', () => console.log(`Rendayt Profissional rodando na porta ${PORT}`));
