import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { RECORDED_NUMBERS } from '../app/recorded-numbers.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const html = read('../index.html');
const recorded = JSON.parse(read('../data/recorded.json'));
const { metrics: m, classes } = recorded;

test('numbers written into the page match the recorded file', () => {
  const found = [...html.matchAll(/data-check="([\w.]+)(?::(\d))?">([^<]+)</g)];
  assert.ok(found.length >= 9);
  for (const [, path, digits, text] of found) {
    const value = path.split('.').reduce((o, k) => o[k], recorded);
    assert.equal(text, digits ? value.toFixed(Number(digits)) : value.toLocaleString('en-US'), path);
  }
});

test('the claims in the prose add up', () => {
  const slow = classes.filter((c) => ['insider_drift', 'low_and_slow_exfil'].includes(c.label));
  const rest = classes.filter((c) => !slow.includes(c));
  const sum = (list, k) => list.reduce((s, c) => s + c[k], 0);
  assert.equal(`${sum(rest, 'inc_detected')} of the ${sum(rest, 'incidents')}`, '174 of the 175');
  assert.equal(sum(slow, 'incidents'), 118); assert.equal(sum(slow, 'inc_detected'), 0);
  assert.equal(m.true_positives + m.false_positives, m.queue_size);
  assert.ok(html.includes('174 of the 175') && html.includes('none of the 118'));
});

test('the followed event is the one described', () => {
  const a = recorded.alerts[0];
  assert.equal(a.entity, 'user_0002'); assert.ok(a.time.startsWith('2026-07-09 18:50'));
  assert.equal(Math.max(...recorded.alerts.map((x) => x.risk)), a.risk);
});

test('recorded columns in the live test match the recorded file', () => {
  const r = RECORDED_NUMBERS['1.0|true'];
  assert.deepEqual([r.k, r.tp, r.fp], [m.queue_size, m.true_positives, m.false_positives]);
  assert.equal(r.precision.toFixed(3), m.precision.toFixed(3)); assert.equal(r.recall.toFixed(3), m.recall.toFixed(3));
  const two = RECORDED_NUMBERS['2.0|true'];
  assert.equal((two.tp / two.k).toFixed(3), m.precision_2pct.toFixed(3)); assert.equal((two.tp / m.n_attacks).toFixed(3), m.recall_2pct.toFixed(3));
  const off = RECORDED_NUMBERS['1.0|false'];
  assert.equal((off.tp / off.k).toFixed(3), '0.699'); assert.equal(off.k - off.tp, 144);
});
