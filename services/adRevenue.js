const pool = require('../db');

const ECPM = Number(process.env.ECPM_BRL || 6.00);

async function recordImpression({ userId, slot, platform, pageUrl }) {
  await pool.query(
    `INSERT INTO ad_impressions (user_id, slot, platform, page_url) VALUES ($1,$2,$3,$4)`,
    [userId, slot || 'default', platform || 'web', pageUrl || null]
  );
}

async function estimateMonthlyEarnings(userId) {
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS impressions
     FROM ad_impressions
     WHERE user_id = $1 AND created_at >= date_trunc('month', NOW())`,
    [userId]
  );
  const impressions = rows[0].impressions;
  const estimated = (impressions / 1000) * ECPM;
  return { impressions, estimated: Number(estimated.toFixed(4)), ecpm: ECPM };
}

async function statsBySlot(userId) {
  const { rows } = await pool.query(
    `SELECT slot, platform, COUNT(*)::int AS n
     FROM ad_impressions
     WHERE user_id = $1 AND created_at >= date_trunc('month', NOW())
     GROUP BY slot, platform ORDER BY n DESC`,
    [userId]
  );
  return rows;
}

module.exports = { recordImpression, estimateMonthlyEarnings, statsBySlot, ECPM };
