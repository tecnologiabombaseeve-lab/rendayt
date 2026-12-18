const pool = require('../db');
const rates = require('./rates');

const DEFAULTS = {
  credit_rate: parseFloat(process.env.CREDIT_RATE || '0.16'),
  crypto_rate: parseFloat(process.env.CRYPTO_RATE || '0.08'),
  ipca_premium: parseFloat(process.env.IPCA_PREMIUM || '0.06'),
  prefixado_rate: parseFloat(process.env.PREFIXADO_RATE || '0.12'),
  platform_yield_spread: parseFloat(process.env.PLATFORM_YIELD_SPREAD || '0.20')
};

const MIXES = {
  conservador: [['cdi', 0.7], ['ipca_plus', 0.3]],
  moderado: [['cdi', 0.4], ['ipca_plus', 0.3], ['credit', 0.2], ['prefixado', 0.1]],
  arrojado: [['cdi', 0.15], ['ipca_plus', 0.25], ['credit', 0.35], ['crypto', 0.25]]
};

async function getConfig() {
  const r = await pool.query('SELECT key, value FROM yield_config');
  const cfg = { ...DEFAULTS };
  r.rows.forEach(row => { cfg[row.key] = Number(row.value); });
  return cfg;
}

async function setConfig(key, value) {
  await pool.query(
    `INSERT INTO yield_config (key, value, updated_at) VALUES ($1, $2, NOW())
     ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()`,
    [key, value]
  );
}

async function getBenchmarks(cfg) {
  const [cdi, selic, ipca] = await Promise.all([
    rates.getCdiAnnual(), rates.getSelicAnnual(), rates.getIpcaAnnual()
  ]);
  return {
    cdi_annual: cdi,
    selic_annual: selic,
    ipca_annual: ipca,
    ipca_plus: ipca + cfg.ipca_premium * 100,
    prefixado_annual: cfg.prefixado_rate * 100,
    credit_annual: cfg.credit_rate * 100,
    crypto_annual: cfg.crypto_rate * 100
  };
}

function rateForAsset(asset, b) {
  switch (asset) {
    case 'cdi': return b.cdi_annual;
    case 'selic': return b.selic_annual;
    case 'ipca_plus': return b.ipca_plus;
    case 'prefixado': return b.prefixado_annual;
    case 'credit': return b.credit_annual;
    case 'crypto': return b.crypto_annual;
    default: return 0;
  }
}

function blendedAnnual(strategy, b) {
  const mix = MIXES[strategy] || MIXES.conservador;
  return mix.reduce((s, [a, w]) => s + w * rateForAsset(a, b), 0);
}

async function accrueForUser(client, user) {
  const cfg = await getConfig();
  const b = await getBenchmarks(cfg);
  const strategy = user.yield_strategy || 'conservador';
  const annual = blendedAnnual(strategy, b);
  const perDay = Math.pow(1 + annual / 100, 1 / 365) - 1;

  const last = new Date(user.last_yield_at || Date.now()).getTime();
  let days = (Date.now() - last) / 86400000;
  if (days > 180) days = 180;
  if (days <= 0.0001) {
    return { gross: 0, userGain: 0, platformGain: 0, balance: Number(user.balance), strategy, annual };
  }

  const goalsRes = await client.query('SELECT id, balance FROM goals WHERE user_id = $1', [user.id]);
  const goals = goalsRes.rows;
  const bal = Number(user.balance);
  const goalTotal = goals.reduce((s, g) => s + Number(g.balance), 0);
  const total = bal + goalTotal;

  if (total <= 0.0001) {
    await client.query('UPDATE users SET last_yield_at = NOW() WHERE id = $1', [user.id]);
    return { gross: 0, userGain: 0, platformGain: 0, balance: bal, strategy, annual };
  }

  const gross = total * perDay * days;
  const spread = cfg.platform_yield_spread;
  const userGain = gross * (1 - spread);
  const platformGain = gross * spread;

  const newBal = bal + (bal / total) * userGain;
  for (const g of goals) {
    const gg = (Number(g.balance) / total) * userGain;
    if (gg > 0) await client.query('UPDATE goals SET balance = balance + $1 WHERE id = $2', [gg, g.id]);
  }
  await client.query(
    'UPDATE users SET balance = $1, yield_total = yield_total + $2, last_yield_at = NOW() WHERE id = $3',
    [newBal, userGain, user.id]
  );

  if (userGain > 0.0001) {
    await client.query(
      `INSERT INTO yield_ledger (user_id, strategy, gross_brl, user_brl, platform_brl, annual_rate)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [user.id, strategy, gross, userGain, platformGain, annual]
    );
  }
  if (platformGain > 0.0001) {
    await client.query(
      `INSERT INTO treasury_log (type, amount_brl, description) VALUES ('yield_spread', $1, $2)`,
      [platformGain, `Spread de rendimento (${strategy})`]
    );
  }

  return { gross, userGain, platformGain, balance: newBal, strategy, annual };
}

module.exports = { getConfig, setConfig, getBenchmarks, MIXES, blendedAnnual, accrueForUser };
