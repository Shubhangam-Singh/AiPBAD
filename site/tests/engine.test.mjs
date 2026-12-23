import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { haversineKm } from '../engine/geo.js';
import { FeatureStore, F, N_FEATURES } from '../engine/features.js';
import { ruleScore } from '../engine/rules.js';
import { runExperiment, rank, evaluate, proveCausality, blend } from '../engine/detector.js';
import { prepare, play, TARGET_KIND } from '../engine/scenario.js';

const recorded = JSON.parse(fs.readFileSync(new URL('../data/recorded.json', import.meta.url)));
const run = runExperiment(42);
const ranking = rank(run), result = evaluate(run, ranking, 1);

test('distances match known city pairs', () => {
  assert.ok(Math.abs(haversineKm('London', 'New York') - 5570) < 10);
  assert.ok(Math.abs(haversineKm('Mumbai', 'Delhi') - 1150) < 15);
});

test('the blend reproduces every recorded risk score', () => {
  for (const a of recorded.alerts) assert.ok(Math.abs(blend(a.rule, a.forest, a.cold) - a.risk) <= 0.11, a.entity);
});

test('the rules reproduce the recorded reasons and points', () => {
  // Rebuild each alert's rule inputs from the numbers in its own sentences,
  // run the rules on them, and expect the same sentences and total back.
  const number = (a, re) => { const hit = a.reasons.find(([, t]) => re.test(t)); return hit ? Number(hit[1].match(/[\d,]+/)[0].replace(/,/g, '')) : 0; };
  const has = (a, re) => a.reasons.some(([, t]) => re.test(t));
  for (const a of recorded.alerts) {
    const x = new Float64Array(N_FEATURES), set = (k, v) => { x[F[k]] = v; };
    set('entity_seen_count', a.cold ? number(a, /^entity has only/) : 50);
    set('ip_fail_count_5min', number(a, /from this source IP within/));
    set('entity_fail_count_10min', number(a, /for this account within/));
    set('auth_result_fail', a.ok ? 0 : 1);
    set('ip_distinct_entities_10min', number(a, /accounts attempted from this IP/));
    set('ip_distinct_entities_60min', number(a, /slow-paced spray/));
    set('geo_velocity_kmph', number(a, /above commercial flight speed/));
    const second = has(a, /^first ever appearance/), other = has(a, /^device fingerprint not/), both = has(a, /^unrecognised device AND/);
    set('fp_is_new', second || other ? 1 : 0); set('entity_distinct_fps', second ? 1 : 2);
    set('geo_is_new', both ? 1 : 0);
    set('novel_resource_breadth_1h', number(a, /never-before-accessed/));
    set('resource_breadth_1h', number(a, /distinct resources in one hour/));
    const late = has(a, /^first-time access/), out = has(a, /^privileged command issued in a session/);
    set('privileged_cmd_flag', out || has(a, /^privileged command issued$/) ? 1 : 0);
    set('new_resource_flag', late || (out && !both && !second && !other) ? 1 : 0);
    set('hour_z', late ? 3 : 0);
    set('auth_method_is_new', has(a, /^authentication method never/) ? 1 : 0);
    const { score, why } = ruleScore(x);
    assert.deepEqual(why.map((w) => w.text), a.reasons.map(([, t]) => t), a.entity);
    assert.ok(Math.abs(score - a.rule) <= 0.051, `${a.entity} ${score} ${a.rule}`);
  }
});

test('a feature row only reflects the past', () => {
  const store = new FeatureStore(), x = new Float64Array(N_FEATURES);
  const e = { entity: 'u', ip: '1', t: Date.UTC(2026, 6, 1, 9), city: 'Pune', resource: 'a', device: 'd', auth: 'sso', ok: true, dur: 10, nRes: 1, cmds: ['login'] };
  store.process(e, x);
  assert.equal(x[F.entity_seen_count], 0); assert.equal(x[F.geo_is_new], 0); assert.equal(x[F.new_resource_flag], 1);
  assert.equal(x[F.day_of_week], 2);                                       // 1 July 2026 is a Wednesday
  store.process({ ...e, t: e.t + 3600000, city: 'London' }, x);
  assert.equal(x[F.geo_is_new], 1); assert.equal(x[F.new_resource_flag], 0);
  assert.ok(Math.abs(x[F.geo_velocity_kmph] - haversineKm('Pune', 'London')) < 1e-6);
});

test('deleting the future changes nothing', () => {
  const proof = proveCausality(run);
  assert.equal(proof.total, 248000);
  assert.equal(proof.same, proof.total);
});

test('fresh data lands near the recorded results', () => {
  let precision = 0, recall = 0;
  const seeds = [42, 43, 44, 45, 46, 47];
  for (const s of seeds) {
    const r = s === 42 ? run : runExperiment(s), m = evaluate(r, rank(r), 1);
    precision += m.precision / seeds.length; recall += m.recall / seeds.length;
  }
  assert.ok(Math.abs(precision - recorded.metrics.precision) < 0.06, `precision ${precision}`);
  assert.ok(Math.abs(recall - recorded.metrics.recall) < 0.05, `recall ${recall}`);
});

test('every attack scene runs and leaves the detector as it was', () => {
  const before = run.store.entities.size, ips = run.store.ips.size;
  for (const attack of Object.keys(TARGET_KIND)) {
    const once = play(run, prepare(run, attack, 0)), twice = play(run, prepare(run, attack, 0));
    assert.deepEqual(once.map((e) => e.risk), twice.map((e) => e.risk), attack);
    assert.ok(once.some((e) => e.attack));
  }
  assert.equal(run.store.entities.size, before); assert.equal(run.store.ips.size, ips);
});

test('the default scenes show what the page says they show', () => {
  const caught = (attack) => play(run, prepare(run, attack, 0)).some((e) => e.attack && e.risk >= result.threshold);
  for (const a of ['brute_force', 'credential_stuffing', 'impossible_travel', 'lateral_movement', 'device_spoofing']) assert.ok(caught(a), a);
  for (const a of ['low_and_slow_exfil', 'insider_drift']) assert.ok(!caught(a), a);
});
