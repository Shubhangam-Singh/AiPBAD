import { $, el, int, ATTACK_NAMES, CLASS_ORDER } from './lib.js';
import { ask } from './worker-client.js';
import { RECORDED_NUMBERS } from './recorded-numbers.js';

let seed = 42, latest = null;
const budget = () => Number($('budget').value), gate = () => $('gate').checked;

function table(m) {
  const rec = RECORDED_NUMBERS[`${budget().toFixed(1)}|${gate()}`];
  const show = (v, f) => (v === undefined || v === null ? el('td', { class: 'n' }, 'not recorded') : el('td', { class: 'n' }, f(v)));
  const three = (x) => x.toFixed(3);
  const rows = [
    ['Events flagged', 'k', int], ['Real attacks among them', 'tp', int], ['Precision', 'precision', three],
    ['Recall', 'recall', three], ['False alarms', 'fp', int], ['False alarms from new accounts', 'coldFalse', int],
  ];
  return el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, ''), el('th', { class: 'n', scope: 'col' }, 'This run'), el('th', { class: 'n', scope: 'col' }, 'Recorded'))),
    el('tbody', {}, rows.map(([label, key, f]) => {
      const now = show(m[key], f); now.classList.add('now');
      return el('tr', {}, el('th', { scope: 'row' }, label), now, rec ? show(rec[key], f) : el('td', { class: 'n' }, 'not recorded'));
    })));
}

function classes(m) {
  return el('table', {}, el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'This run'), el('th', { scope: 'col' }, 'Attack events caught'))),
    el('tbody', {}, CLASS_ORDER.map((key) => {
      const c = m.classes[key];
      return el('tr', {}, el('td', {}, ATTACK_NAMES[key]), el('td', {}, el('div', { class: 'cell' },
        el('span', { class: 'track' }, el('i', { style: { width: `${(100 * c.caught) / c.events}%` } })),
        el('span', { class: 'n' }, `${c.caught} of ${c.events}`))));
    })));
}

function render(m) {
  latest = m;
  $('bench-table').replaceChildren(table(m));
  $('bench-classes').replaceChildren(classes(m));
  $('bench-state').textContent = `Seed ${seed}: ${int(m.n)} events, ${int(m.attacks)} of them attacks, scored in your browser.`;
}

let queued = false;
async function refresh() {
  $('budget-out').textContent = `${budget().toFixed(1)}%`;
  if (queued) return;
  queued = true;
  await new Promise(requestAnimationFrame);
  queued = false;
  render((await ask('evaluate', { budget: budget(), gate: gate() })).result);
}

export function enable(on) { for (const id of ['rerun', 'budget', 'gate']) $(id).disabled = !on; }
export const ready = (m) => { enable(true); render(m); };
export const stage = (text, done) => { if (latest || done > 0) $('bench-state').textContent = `${text}: ${Math.round(done * 100)}%`; };

export function setup(rerun) {
  $('budget').addEventListener('input', refresh);
  $('gate').addEventListener('change', refresh);
  $('rerun').addEventListener('click', async () => {
    seed += 1;
    enable(false);
    await rerun(seed);
    enable(true);
    if (document.activeElement === document.body) $('rerun').focus({ preventScroll: true });
    await refresh();
  });
}
