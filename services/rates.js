// Busca benchmarks reais no Banco Central (API pública) com cache + fallback.
// Séries usadas:
//   4389  = Selic acumulada no mês (anualizada base 252)  -> já vem anualizada ✅
//   4390  = CDI acumulado no mês (parcial)                -> precisa anualizar
//   433   = IPCA mensal (%)                               -> anualizar
//
// Estratégia do CDI: usa a Selic anualizada (4389) como proxy do CDI (são praticamente
// idênticos no Brasil), e se ela falhar, tenta anualizar a 4390, e por último cai no FALLBACK.

const cache = new Map();
const TTL = 6 * 3600 * 1000; // 6 horas
const FALLBACK = { cdi: 10.65, selic: 10.75, ipca: 4.5 };

async function fetchSeries(series, n = 1) {
  const key = `${series}:${n}`;
  const c = cache.get(key);
  if (c && Date.now() - c.ts < TTL) return c.data;
  try {
    const url = `https://api.bcb.gov.br/dados/serie/bcdata.sgs.${series}/dados/ultimos/${n}?formato=json`;
    const r = await fetch(url);
    if (!r.ok) throw new Error(`BCB ${r.status}`);
    const j = await r.json();
    cache.set(key, { ts: Date.now(), data: j });
    return j;
  } catch (e) {
    console.error(`BCB série ${series} falhou:`, e.message);
    return null;
  }
}

async function getSelicAnnual() {
  const j = await fetchSeries(process.env.BCB_SELIC_SERIES || '4389', 1);
  const v = parseFloat(j?.[0]?.valor);
  if (!isNaN(v) && v > 0 && v < 50) return v;
  return FALLBACK.selic;
}

async function getCdiAnnual() {
  // 1) Tenta Selic anualizada como proxy (mais confiável)
  const selic = await getSelicAnnual();
  if (selic && selic > 5) return selic;

  // 2) Se Selic falhou, tenta CDI (4390) e anualiza
  const j = await fetchSeries(process.env.BCB_CDI_SERIES || '4390', 1);
  const v = parseFloat(j?.[0]?.valor);
  if (!isNaN(v) && v > 0) {
    if (v < 5) {
      // CDI acumulado no mês (parcial) -> anualiza
      const annualized = (Math.pow(1 + v / 100, 12) - 1) * 100;
      return Math.max(annualized, FALLBACK.cdi);
    }
    return v;
  }

  // 3) Fallback fixo (evita quebrar a UI quando BCB está fora)
  return FALLBACK.cdi;
}

async function getIpcaMonthly() {
  const j = await fetchSeries(process.env.BCB_IPCA_SERIES || '433', 1);
  const v = parseFloat(j?.[0]?.valor);
  return !isNaN(v) ? v : 0.35;
}

async function getIpcaAnnual() {
  const m = await getIpcaMonthly();
  return (Math.pow(1 + m / 100, 12) - 1) * 100;
}

module.exports = { getCdiAnnual, getSelicAnnual, getIpcaMonthly, getIpcaAnnual };
