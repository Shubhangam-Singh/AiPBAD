// Port of run_detection() and evaluate() in code/detection_model.py.
import { buildWorld, SIM_START, DAY } from './world.js';
import { buildFeatures, F, N_FEATURES, FeatureStore } from './features.js';
import { ruleScore } from './rules.js';
import { IsolationForest } from './forest.js';

export const RULE_WEIGHT = 0.55, FOREST_WEIGHT = 0.45, COLD_NUDGE = 5, BASELINE_DAYS = 7;
const r2 = (x) => Math.round(x * 100) / 100;

export function blend(rule, forest, cold) {
  const risk = r2(RULE_WEIGHT * rule + FOREST_WEIGHT * forest);
  return cold ? Math.min(100, r2(risk + COLD_NUDGE)) : risk;
}

export function scoreEvent(X, o, forestModel, gate = true) {
  const rules = ruleScore(X, o, gate);
  const forest = r2(forestModel.score(X, o));
  const cold = X[o + F.is_cold_start] === 1;
  return { rule: rules.score, why: rules.why, forest, cold, risk: blend(rules.score, forest, cold) };
}

export function runExperiment(seed, onProgress = () => {}) {
  onProgress('Writing 14 days of access logs', 0);
  const world = buildWorld(seed);
  const n = world.events.length;
  const { X, store } = buildFeatures(world.events, (p) => onProgress('Learning each account', 0.1 + 0.3 * p));
  let train = 0;
  while (train < n && world.events[train].t < world.events[0].t + BASELINE_DAYS * DAY) train++;
  onProgress('Fitting the forest on week one', 0.4);
  const forest = IsolationForest.fit(X, train, N_FEATURES, seed + 42, (p) => onProgress('Fitting the forest on week one', 0.4 + 0.25 * p));
  const forestScore = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    forestScore[i] = r2(forest.score(X, i * N_FEATURES));
    if (i % 2000 === 0) onProgress('Scoring every event', 0.65 + 0.35 * (i / n));
  }
  return { seed, world, X, store, forest, forestScore, n, train };
}

export function rank(run, gate = true) {
  const { X, n, forestScore } = run;
  const risk = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    const o = i * N_FEATURES;
    risk[i] = blend(ruleScore(X, o, gate).score, forestScore[i], X[o + F.is_cold_start] === 1);
  }
  const order = Uint32Array.from({ length: n }, (_, i) => i).sort((a, b) => risk[b] - risk[a] || a - b);
  return { risk, order };
}

export function evaluate(run, ranking, budgetPct = 1) {
  const { world: { events }, X, n } = run;
  const k = Math.max(1, Math.round((n * budgetPct) / 100));
  const flagged = new Uint8Array(n);
  for (let i = 0; i < k; i++) flagged[ranking.order[i]] = 1;
  const classes = {}, incidents = new Map();
  let tp = 0, attacks = 0, coldFalse = 0;
  for (let i = 0; i < n; i++) {
    const e = events[i];
    if (e.label === 'normal') { if (flagged[i] && X[i * N_FEATURES + F.is_cold_start]) coldFalse++; continue; }
    attacks++;
    const c = classes[e.label] ??= { events: 0, caught: 0, incidents: 0, incidentsCaught: 0 };
    c.events++;
    if (flagged[i]) { tp++; c.caught++; }
    const key = `${e.label}|${e.entity}|${Math.floor((e.t - SIM_START) / DAY)}`;
    incidents.set(key, incidents.get(key) || flagged[i] === 1);
  }
  for (const [key, hit] of incidents) {
    const c = classes[key.split('|')[0]];
    c.incidents++; if (hit) c.incidentsCaught++;
  }
  return {
    budgetPct, k, n, attacks, tp, fp: k - tp, coldFalse, precision: tp / k, recall: tp / attacks,
    ceiling: Math.min(k, attacks) / attacks, fpRate: (100 * (k - tp)) / (n - attacks),
    threshold: ranking.risk[ranking.order[k - 1]], classes,
  };
}

// The project's non-leakage check: recompute the first rows with the future
// deleted, and count values that are not bit-for-bit the same.
export function proveCausality(run, rows = 8000) {
  const store = new FeatureStore();
  const out = new Float64Array(N_FEATURES);
  let same = 0;
  const first = run.world.events.slice(0, rows);
  first.forEach((e, i) => {
    store.process(e, out, 0);
    for (let j = 0; j < N_FEATURES; j++) if (Object.is(out[j], run.X[i * N_FEATURES + j])) same++;
  });
  return { same, total: first.length * N_FEATURES, rows: first.length, deleted: run.n - first.length };
}
