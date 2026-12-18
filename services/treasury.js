const pool = require('../db');

async function fundTreasury({ amount, description, metadata, type = 'funding' }) {
  const amountRounded = Math.round(Number(amount) * 100) / 100;
  if (!amountRounded || amountRounded <= 0) throw new Error('Valor inválido');

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      'UPDATE platform_treasury SET brl_balance = brl_balance + $1, updated_at = NOW() WHERE id = 1',
      [amountRounded]
    );
    await client.query(
      `INSERT INTO treasury_log (type, amount_brl, description, metadata) VALUES ($1,$2,$3,$4)`,
      [type, amountRounded, description || 'Aporte', metadata ? JSON.stringify(metadata) : null]
    );
    await client.query('COMMIT');
    return { ok: true, amount: amountRounded };
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}

async function reconcileWithAsaas({ minDelta = 0.10 } = {}) {
  const asaas = require('./asaas');
  const asaasBalance = await asaas.getBalance();

  const { rows } = await pool.query('SELECT brl_balance FROM platform_treasury WHERE id = 1');
  const brl = Number(rows[0].brl_balance);
  const delta = asaasBalance - brl;

  if (delta > minDelta) {
    // Evita duplicar enquanto um saque está em andamento
    const pending = await pool.query(
      `SELECT COUNT(*)::int AS n FROM transactions
       WHERE type='withdraw' AND metadata->>'status'='pending'
       AND created_at > NOW() - INTERVAL '5 minutes'`
    );
    if (pending.rows[0].n > 0) {
      return { ok: true, skipped: 'pending_withdrawals', delta, asaas_balance: asaasBalance };
    }

    await fundTreasury({
      amount: delta,
      description: 'Reconciliação automática Asaas',
      type: 'funding_auto',
      metadata: { asaas_balance: asaasBalance, brl_before: brl }
    });
    return { ok: true, funded: delta, asaas_balance: asaasBalance };
  }

  return { ok: true, funded: 0, asaas_balance: asaasBalance, brl_balance: brl };
}

module.exports = { fundTreasury, reconcileWithAsaas };
