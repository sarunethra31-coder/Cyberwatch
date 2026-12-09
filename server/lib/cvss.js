/**
 * Deterministic FIRST.org CVSS v3.1 Base Score Calculator.
 * Reference: https://www.first.org/cvss/v3.1/specification-document
 */

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: {
    U: { N: 0.85, L: 0.62, H: 0.27 },
    C: { N: 0.85, L: 0.68, H: 0.5 },
  },
  UI: { N: 0.85, R: 0.62 },
  CIA: { N: 0.0, L: 0.22, H: 0.56 },
};

function roundUp1(num) {
  const intInput = Math.round(num * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function severityFromScore(score) {
  if (score === 0) return 'None';
  if (score <= 3.9) return 'Low';
  if (score <= 6.9) return 'Medium';
  if (score <= 8.9) return 'High';
  return 'Critical';
}

export function serializeCvssVector(m) {
  return `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`;
}

export function parseCvssVector(vectorStr) {
  const defaults = { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' };
  if (!vectorStr || typeof vectorStr !== 'string') return defaults;
  const parts = vectorStr.replace(/^CVSS:3\.[01]\//i, '').split('/');
  const out = { ...defaults };
  for (const part of parts) {
    const [k, v] = part.split(':');
    if (k && v && k in out) out[k] = v.toUpperCase();
  }
  return out;
}

export function calculateCVSS31(metrics) {
  const m = typeof metrics === 'string' ? parseCvssVector(metrics) : metrics;
  const av = WEIGHTS.AV[m.AV];
  const ac = WEIGHTS.AC[m.AC];
  const pr = WEIGHTS.PR[m.S]?.[m.PR];
  const ui = WEIGHTS.UI[m.UI];
  const c = WEIGHTS.CIA[m.C];
  const i = WEIGHTS.CIA[m.I];
  const a = WEIGHTS.CIA[m.A];

  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) {
    throw new Error('Invalid CVSS v3.1 metric values.');
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  let impact;
  if (m.S === 'U') {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }

  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore = 0;
  if (impact > 0) {
    if (m.S === 'U') {
      baseScore = roundUp1(Math.min(impact + exploitability, 10));
    } else {
      baseScore = roundUp1(Math.min(1.08 * (impact + exploitability), 10));
    }
  }

  return {
    vector: serializeCvssVector(m),
    score: baseScore,
    severity: severityFromScore(baseScore),
    impactSubscore: Number(Math.max(0, impact).toFixed(1)),
    exploitabilitySubscore: Number(exploitability.toFixed(1)),
  };
}

