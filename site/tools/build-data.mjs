// Builds data/recorded.json from the files already in this repository:
//   dashboard/alerts.json   the 400 riskiest alerts with their explanations
//   dashboard/index.html    the metrics and per-account facts embedded in it
// Run from the site folder: node tools/build-data.mjs
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = new URL('../../', import.meta.url);
const read = (p) => fs.readFileSync(fileURLToPath(new URL(p, root)), 'utf8');

const alerts = JSON.parse(read('dashboard/alerts.json'));

function embedded(html) {                         // the `const D = {...}` literal
  const start = html.indexOf('const D = ') + 'const D = '.length;
  let depth = 0, inString = false, escaped = false;
  for (let i = start; i < html.length; i++) {
    const c = html[i];
    if (inString) { if (escaped) escaped = false; else if (c === '\\') escaped = true; else if (c === '"') inString = false; }
    else if (c === '"') inString = true;
    else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return JSON.parse(html.slice(start, i + 1));
  }
  throw new Error('dashboard data not found');
}
const D = embedded(read('dashboard/index.html'));

// Points per reason, from rule_score() in code/detection_model.py.
const num = (s) => Number(s.match(/[\d,]+/)[0].replace(/,/g, ''));
const POINTS = [
  [/^entity has only/, () => 0],
  [/failed authentications from this source IP/, (s) => Math.min(30, 3 * num(s))],
  [/failed authentications for this account/, (s) => Math.min(22, 3 * num(s))],
  [/distinct accounts attempted from this IP in 10/, (s) => Math.min(28, 3.5 * num(s))],
  [/slow-paced spray/, () => 14],
  [/above commercial flight speed/, () => 12],
  [/not achievable by any civil aircraft/, () => 12],
  [/effectively simultaneous/, () => 10],
  [/^first ever appearance of a second device/, () => 16],
  [/^device fingerprint not previously seen/, () => 6],
  [/^unrecognised device AND/, () => 12],
  [/never-before-accessed resources/, (s) => Math.min(40, 12 + 4 * num(s))],
  [/distinct resources in one hour/, () => 8],
  [/^privileged command issued in a session/, () => 14],
  [/^privileged command issued$/, () => 4],
  [/^first-time access to a resource/, () => 10],
  [/^authentication method never/, () => 6],
];
const points = (text) => {
  const hit = POINTS.find(([re]) => re.test(text));
  if (!hit) throw new Error(`no points for: ${text}`);
  return hit[1](text);
};

let wrong = 0;
const out = alerts.map((a) => {
  const reasons = a.rule_reasons.map((t) => [points(t), t]);
  const total = Math.min(100, reasons.reduce((s, [p]) => s + p, 0));
  if (Math.abs(total - a.rule_score) > 0.051) { wrong++; console.log('mismatch', a.session_id, total, a.rule_score); }
  let risk = 0.55 * a.rule_score + 0.45 * a.if_score + (a.is_cold_start ? 5 : 0);
  if (Math.abs(risk - a.risk_score) > 0.11) { wrong++; console.log('blend', a.session_id, risk, a.risk_score); }
  return {
    entity: a.entity_id, type: a.entity_type, time: a.timestamp, risk: a.risk_score, rule: a.rule_score,
    forest: a.if_score, cold: a.is_cold_start, named: a.predicted_attack_type, about: a.explained_as,
    sure: a.predicted_attack_confidence, reasons,
    model: a.model_reasons.map((m) => [m.phrase, m.value, m.contribution]),
    ip: a.source_ip, city: a.geo_location, resource: a.resource_accessed, auth: a.auth_method,
    ok: a.auth_result === 'success', device: a.device_fingerprint, cmds: a.command_sequence,
    truth: a.ground_truth_DEMO_ONLY,
  };
});
if (wrong) throw new Error(`${wrong} alerts do not add up`);

const accounts = Object.fromEntries(Object.values(D.history).map((h) => [h.entity_id, {
  events: h.total_events, alerts: h.n_alerts, city: h.usual_geo, cities: h.distinct_geo, devices: h.distinct_devices,
}]));

const k = D.kpis;
const recorded = {
  source: 'Shubhangam-Singh/AiPBAD', generated: D.meta.generated, metrics: k,
  classes: D.charts.detection, daily: D.charts.daily, named: D.charts.by_type, alerts: out, accounts,
};
fs.writeFileSync(fileURLToPath(new URL('../data/recorded.json', import.meta.url)), JSON.stringify(recorded));
console.log(`${out.length} alerts, every rule total and blended score adds up; ${Object.keys(accounts).length} accounts`);
