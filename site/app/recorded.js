// Everything on the page that comes from the project's recorded run.
import { $, el, svg, int, ATTACK_NAMES, CLASS_ORDER, KINDS, points, sumBar, sentence, day, weekday, clock } from './lib.js';

const DAY = 86400000, FIRST = Date.UTC(2026, 6, 1);
const time = (a) => Date.parse(`${a.time.replace(' ', 'T')}Z`);

function shap(list) {
  const top = Math.max(...list.map(([, , c]) => Math.abs(c)));
  return el('div', { class: 'shap' }, list.flatMap(([phrase, value, c]) => [
    el('span', {}, `${sentence(phrase)}${value === '1' || value === '0' ? '' : `: ${value}`}`),
    el('span', {}, el('i', { class: c < 0 ? 'neg' : null, style: { width: `${(100 * Math.abs(c)) / top}%` } }))]));
}

const GROUPS = [
  ['When', 'hour of day, day of week, outside working hours, hour compared with this account\'s own habit, gap since the last session'],
  ['History', 'events seen so far, whether the account is still new'],
  ['New for this account', 'resource, address, city, device, sign-in method, not its main device, number of cities, number of devices'],
  ['Place', 'distance from the usual city, travel speed since the last session'],
  ['Failures', 'this sign-in failed, recent failures on this account, recent failures from this address'],
  ['Address', 'accounts tried from it in 10 minutes, in 60 minutes, how often it has been seen'],
  ['Session', 'length, length compared with this account\'s habit, resources touched'],
  ['Breadth', 'different resources in the last hour, first-time resources in the last hour'],
  ['Commands', 'an admin command was used, how many commands, how many different ones'],
];

function steps(a) {
  const step = (title, body, file, side) => el('div', { class: 'step' },
    el('div', {}, el('h3', {}, title), ...body.map((t) => el('p', {}, t)), el('p', { class: 'file' }, file)), el('div', {}, side));
  const kv = (cls, rows) => el('dl', { class: `kv ${cls}` }, rows.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
  const from = (re) => a.reasons.map(([, t]) => t).find((t) => re.test(t))?.match(/[\d,]+/)[0];
  $('steps').replaceChildren(
    step('It arrives as one line in a log', ['Who, when, from where, on which device, and what they did. Nothing marks it as an attack.'], 'code/data_generator.py',
      kv('raw', [['time', a.time], ['account', a.entity], ['address', a.ip], ['city', a.city], ['device', a.device], ['sign-in', `${a.auth}, ${a.ok ? 'success' : 'failed'}`], ['resource', a.resource], ['commands', a.cmds]])),
    step('It is measured against the account\'s own past', ['31 numbers describe how this event differs from what the account, and the address it came from, did before. The account\'s memory is updated only after the event is measured.'], 'code/features.py',
      [kv('num', [
        ['Failed sign-ins from this address in 5 minutes', from(/source IP within/)], ['Accounts tried from this address in 10 minutes', from(/distinct accounts attempted/)],
        ['Travel speed since the last session', `${from(/implied travel speed [\d,]/)} km/h`], ['Devices this account had used before', '1'], ['Length of the session', `${a.model.find(([p]) => p === 'session length')[1]} seconds`]]),
      el('details', { class: 'all' }, el('summary', {}, 'All 31 measurements'), el('ul', { class: 'groups' }, GROUPS.map(([g, t]) => el('li', {}, el('b', {}, `${g}: `), t))))]),
    step('Rules add points for known tricks', ['Each rule that fires adds points and one plain sentence. An analyst can read it, check it and argue with it.'], 'code/detection_model.py', points(a.reasons, true)),
    step('A second opinion comes from a model that was never told what an attack is', ['An Isolation Forest learns the shape of the first week and scores how strange each later event is. It can notice odd combinations that nobody wrote a rule for, but it cannot explain itself.'], 'code/detection_model.py',
      [el('p', { class: 'big' }, a.forest.toFixed(1)), el('p', {}, 'out of 100 for strangeness')]),
    step('The two are blended into one risk score', ['Rules count for a little more, because a person needs a reason they can defend.'], 'code/detection_model.py',
      [el('p', { class: 'big' }, a.risk.toFixed(1)), sumBar(a)]),
    step('The riskiest 1% get a name and an explanation', [`A random forest names the type of attack. Here it says ${ATTACK_NAMES[a.named].toLowerCase()}, and it is ${(a.sure * 100).toFixed(1)}% sure. Below 45% it says "uncertain". The bars show what pushed it towards that name.`], 'code/classify_anomaly.py, code/explainability.py',
      [el('p', { class: 'big' }, ATTACK_NAMES[a.named]), shap(a.model)]));
}

const NAIVE = [                                  // report section 3.2
  ['Signed in away from home', 0.1], ['Touched more than one resource', 0.03], ['Failed sign-in', 0.089],
  ['Used an admin command', 0.173], ['Any of the first three', 0.041],
];
function naive(own) {
  const bar = ([label, p], cls = '') => el('div', { class: `barrow ${cls}` }, el('span', {}, label),
    el('span', { class: 'track' }, el('i', { style: { width: `${p * 85}%` } }), el('b', {}, `${(p * 100).toFixed(0)}%`)));
  $('naive').replaceChildren(...NAIVE.map((x) => bar(x)), bar(['AiPBAD, riskiest 1%', own], 'own'));
}

function tally(m, classes) {
  const slow = classes.filter((c) => ['insider_drift', 'low_and_slow_exfil'].includes(c.label)).reduce((s, c) => s + c.total, 0);
  const rows = [
    [`${m.queue_size} alerts raised`, [[m.true_positives, 'red', `${m.true_positives} real attacks`], [m.false_positives, 'ink', `${m.false_positives} false alarms`]]],
    [`${m.n_attacks} attack events planted`, [[m.true_positives, 'red', `${m.true_positives} caught`],
      [m.n_attacks - m.true_positives - slow, 'pale', `${m.n_attacks - m.true_positives - slow} missed`], [slow, 'pale', `${slow} missed, slow kinds`]]],
  ];
  const colour = { red: '#cf2a17', ink: '#17181a', pale: '#c4c6c8' };
  $('tally').replaceChildren(...rows.map(([title, parts]) => {
    const canvas = el('canvas', { role: 'img', 'aria-label': `${title}: ${parts.map((p) => p[2]).join(', ')}` });
    const marks = el('div', { class: 'marks' });
    const draw = () => {
      const w = canvas.clientWidth, h = canvas.clientHeight, dpr = devicePixelRatio || 1;
      if (!w) return;
      canvas.width = w * dpr; canvas.height = h * dpr;
      const c = canvas.getContext('2d'); c.scale(dpr, dpr);
      const unit = w / m.n_attacks, tick = unit > 1.7 ? unit - 0.8 : unit;
      let i = 0; const labels = [];
      parts.forEach(([n, key, label], p) => {
        c.fillStyle = colour[key];
        for (let k = 0; k < n; k++, i++) c.fillRect(i * unit, p === 2 ? h * 0.35 : 0, tick, p === 2 ? h * 0.65 : h);
        const s = el('span', {}, label);
        const end = i * unit;
        if (p === 0) s.style.left = '0'; else if (p === parts.length - 1) { s.style.right = `${w - end}px`; } else s.style.left = `${(i - n) * unit}px`;
        labels.push(s);
      });
      if (w < 620 && parts.length === 3) { labels[1].textContent = ''; labels[2].textContent = `${m.n_attacks - m.true_positives} missed, ${slow} of them slow kinds`; }
      marks.replaceChildren(...labels);
    };
    const row = el('div', { class: 'row' }, el('p', {}, el('b', {}, title)), canvas, marks);
    new ResizeObserver(draw).observe(canvas);
    return row;
  }));
}

function classTable(classes) {
  const cell = (hit, all, label) => el('td', {}, el('div', { class: 'cell', 'data-l': label },
    el('span', { class: 'track' }, el('i', { style: { width: `${(100 * hit) / all}%` } })), el('span', {}, `${hit} of ${all}`)));
  $('classes').replaceChildren(el('table', { class: 'class-table' },
    el('thead', {}, el('tr', {}, ['Attack', 'Incidents caught', 'Single events caught'].map((t) => el('th', { scope: 'col' }, t)))),
    el('tbody', {}, CLASS_ORDER.map((key) => {
      const c = classes.find((x) => x.label === key);
      return el('tr', {}, el('td', {}, ATTACK_NAMES[key]), cell(c.inc_detected, c.incidents, 'Incidents'), cell(c.caught, c.total, 'Events'));
    }))));
}

// ---- alert sheet -----------------------------------------------------------
function sheet(data) {
  const alerts = data.alerts.map((a, rank) => ({ ...a, rank, t: time(a), attack: a.truth !== 'normal' }));
  let shown = alerts, current = alerts[0], page = 0, geometry = null;
  const names = [...new Set(alerts.map((a) => a.named))].sort((a, b) => ATTACK_NAMES[a].localeCompare(ATTACK_NAMES[b]));
  $('f-type').append(...names.map((n) => el('option', { value: n }, ATTACK_NAMES[n])));

  function draw() {
    const box = $('drum'), w = box.clientWidth;
    if (!w) return;
    const small = w < 560, left = small ? 50 : 84, row = small ? 40 : 46, top = 30, bottom = 6, right = 8;
    const h = top + 14 * row + bottom, span = w - left - right;
    const pos = (a) => {
      const d = Math.floor((a.t - FIRST) / DAY), x = left + ((a.t - FIRST - d * DAY) / DAY) * span;
      const base = top + d * row + row * 0.6, len = (a.risk / 100) * row * (a.attack ? 0.78 : 0.58);
      return { x, base, y: a.attack ? base - len : base + len };
    };
    const on = new Set(shown);
    const root = svg('svg', { height: h, viewBox: `0 0 ${w} ${h}`, role: 'img', 'aria-label': 'Alerts by day and hour. The same alerts are in the table below.' });
    for (let k = 0; k <= 24; k += small ? 6 : 3) {
      const x = left + (k / 24) * span;
      root.append(svg('line', { class: 'hour', x1: x, x2: x, y1: top - 4, y2: h }),
        svg('text', { class: 'soft', x, y: 18, 'text-anchor': k === 24 ? 'end' : k ? 'middle' : 'start' }, `${String(k).padStart(2, '0')}:00`));
    }
    for (let d = 0; d < 14; d++) {
      const y = top + d * row + row * 0.6, t = FIRST + d * DAY;
      root.append(svg('line', { class: 'base', x1: left, x2: w - right, y1: y, y2: y }),
        svg('text', { x: 0, y: y + 5 }, small ? day(t) : `${weekday(t)} ${day(t)}`));
    }
    const p = pos(current);
    root.append(svg('rect', { class: 'ring', x: p.x - 5, y: Math.min(p.base, p.y) - 5, width: 10, height: Math.abs(p.base - p.y) + 10 }));
    for (const a of [...alerts].sort((x, y) => on.has(x) - on.has(y))) {
      const q = pos(a);
      root.append(svg('line', { class: `m${on.has(a) ? (a.attack ? ' atk' : '') : ' off'}`, x1: q.x, x2: q.x, y1: q.base, y2: q.y }));
    }
    geometry = shown.map((a) => ({ a, ...pos(a) }));
    box.replaceChildren(root);
  }

  function detail() {
    const a = current, acc = data.accounts[a.entity], where = shown.indexOf(a);
    $('alert-detail').replaceChildren(
      el('h3', {}, `${ATTACK_NAMES[a.named]}${a.named === 'uncertain' ? ' type' : ''}`),
      el('div', { class: 'risk-now' }, el('b', {}, a.risk.toFixed(1)), el('span', { class: `truth${a.attack ? ' atk' : ''}` },
        a.attack ? (a.truth === a.named ? 'A real attack, named correctly' : `A real attack: ${ATTACK_NAMES[a.truth].toLowerCase()}`) : 'A false alarm')),
      el('p', { class: 'facts' }, `${a.entity}, ${weekday(a.t)} ${day(a.t)} at ${clock(a.t)}, from ${a.city}. This account is a ${KINDS[a.type]} usually seen in ${acc.city}, with ${acc.events} events on ${acc.devices} device${acc.devices === 1 ? '' : 's'} over the 14 days.`),
      points(a.reasons.length ? a.reasons : [[0, 'no rule fired, so the score comes from the forest alone']], true),
      sumBar(a),
      el('h4', {}, a.named === 'uncertain' ? `No name was given: the best guess, ${ATTACK_NAMES[a.about].toLowerCase()}, was only ${(a.sure * 100).toFixed(0)}% sure` : `What pointed to ${ATTACK_NAMES[a.named].toLowerCase()} (${(a.sure * 100).toFixed(0)}% sure)`),
      shap(a.model),
      el('div', { class: 'step-btns' },
        el('button', { class: 'quiet', type: 'button', disabled: where <= 0, onclick: () => go(where - 1) }, 'Riskier'),
        el('button', { class: 'quiet', type: 'button', disabled: where >= shown.length - 1, onclick: () => go(where + 1) }, 'Less risky')));
  }

  function table() {
    const size = 12, pages = Math.max(1, Math.ceil(shown.length / size));
    page = Math.min(page, pages - 1);
    const turn = (d) => { page += d; table(); };
    $('alert-table').replaceChildren(
      el('div', { class: 'scroll' }, el('table', {}, el('thead', {}, el('tr', {}, ['Risk', 'When', 'Account', 'Named as', 'Really'].map((t) => el('th', { scope: 'col' }, t)))),
        el('tbody', {}, shown.slice(page * size, page * size + size).map((a) => el('tr', {},
          el('td', {}, a.risk.toFixed(1)), el('td', {}, `${day(a.t)}, ${clock(a.t, false)}`), el('td', {}, a.entity), el('td', {}, ATTACK_NAMES[a.named]), el('td', {}, ATTACK_NAMES[a.truth])))))),
      el('div', { class: 'pager' }, el('button', { class: 'quiet', type: 'button', disabled: page === 0, onclick: () => turn(-1) }, 'Back'),
        el('span', {}, `Page ${page + 1} of ${pages}`), el('button', { class: 'quiet', type: 'button', disabled: page >= pages - 1, onclick: () => turn(1) }, 'Next')));
  }

  function go(i) { current = shown[i]; draw(); detail(); }
  function filter() {
    const type = $('f-type').value, truth = $('f-truth').value;
    shown = alerts.filter((a) => (!type || a.named === type) && (!truth || (truth === 'attack') === a.attack));
    $('f-count').textContent = shown.length ? `${shown.length} alerts, ${shown.filter((a) => a.attack).length} of them real attacks` : 'No alerts match. Choose another pair.';
    if (shown.length && !shown.includes(current)) current = shown[0];
    page = 0; draw(); detail(); table();
  }
  $('f-type').addEventListener('change', filter);
  $('f-truth').addEventListener('change', filter);
  $('drum').addEventListener('click', (e) => {
    const r = $('drum').getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    let best = null, near = 40;
    for (const g of geometry) {
      const dy = Math.max(Math.min(g.base, g.y) - y, 0, y - Math.max(g.base, g.y)), d = Math.hypot(x - g.x, dy);
      if (d < near) { near = d; best = g; }
    }
    if (best) go(shown.indexOf(best.a));
  });
  let width = 0;
  new ResizeObserver(() => { const w = $('drum').clientWidth; if (w !== width) { width = w; draw(); } }).observe($('drum'));
  filter();
}

export function render(data) {
  steps(data.alerts[0]);
  naive(data.metrics.precision);
  tally(data.metrics, data.classes);
  classTable(data.classes);
  sheet(data);
}
