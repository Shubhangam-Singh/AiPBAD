import { $, el, calm, int, day, clock, span, ATTACK_NAMES, KINDS, points, sumBar } from './lib.js';
import { ask } from './worker-client.js';
import { Strip } from './strip.js';

const ATTACKS = [
  ['brute_force', 'One attacker keeps guessing the password of one account.'],
  ['credential_stuffing', 'Logins leaked from another site are tried on many accounts at once.'],
  ['impossible_travel', 'The account signs in from home, then from a far-off city about an hour later or less.'],
  ['lateral_movement', 'A hijacked account sweeps through resources it has never opened.'],
  ['device_spoofing', 'Someone poses as a trusted machine, from an unknown device in another city.'],
  ['low_and_slow_exfil', 'A thief opens one unfamiliar resource each night, for eight nights.'],
  ['insider_drift', 'An employee slowly starts opening things outside their usual work.'],
];
const SLOW = ['low_and_slow_exfil', 'insider_drift'];

const state = { attack: 'lateral_movement', picks: {}, scene: null, playing: 0, done: false, ready: false };
const strip = new Strip($('strip'), $('strip-scroll'), (i) => { show(i); });

function tabs() {
  $('attacks').replaceChildren(...ATTACKS.map(([key]) => el('button', {
    class: 'tab', type: 'button', role: 'radio', 'aria-checked': String(key === state.attack),
    tabindex: key === state.attack ? 0 : -1, 'data-key': key, onclick: () => choose(key),
  }, ATTACK_NAMES[key])));
}
$('attacks').addEventListener('keydown', (e) => {
  const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
  if (!step) return;
  e.preventDefault();
  const keys = ATTACKS.map(([k]) => k);
  choose(keys[(keys.indexOf(state.attack) + step + keys.length) % keys.length]);
  $('attacks').querySelector('[aria-checked=true]').focus();
});

function hours(t) {
  if (t.type !== 'user') return 'works around the clock';
  const lo = Math.max(0, Math.round(t.hour - t.hourSd)), hi = Math.min(24, Math.round(t.hour + t.hourSd));
  return `usually active ${String(lo).padStart(2, '0')}:00 to ${String(hi).padStart(2, '0')}:00`;
}
const count = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

function describeTarget(scene) {
  const t = scene.target;
  if (!t) return `Target: ${scene.accounts} accounts, each with its own learned pattern.`;
  const place = t.cityShare > 0.97 ? t.city : `mostly ${t.city}`;
  return `Target: ${t.id}, a ${KINDS[t.type]}. Learned so far: ${place}, ${count(t.devices, 'device')}, ${hours(t)}, ${count(t.resources, 'resource')}.`;
}

async function load() {
  const token = ++state.playing;
  state.done = false;
  const scene = await ask('scene', { attack: state.attack, pick: state.picks[state.attack] ?? 0 });
  if (token !== state.playing) return;
  state.scene = scene;
  $('what').textContent = ATTACKS.find(([k]) => k === state.attack)[1];
  $('target').textContent = describeTarget(scene);
  strip.load(scene, 'Attack starts');
  $('log').replaceChildren();
  scene.past.forEach((_, i) => logRow(i));
  $('verdict').textContent = '';
  $('verdict').className = 'verdict';
  $('readout').hidden = false;
  scrollLog();
  show(scene.past.length - 1);
  buttons('Run the attack');
}

function buttons(label, playing = false) {
  const held = [$('go'), $('skip'), $('other')].includes(document.activeElement);
  $('go').textContent = label; $('go').disabled = playing;
  $('skip').hidden = !playing;
  $('other').hidden = !state.done;
  $('other').textContent = state.attack === 'credential_stuffing' ? 'Try other accounts' : 'Try another account';
  $('strip').classList.toggle('done', state.done);
  if (held) $(playing ? 'skip' : 'go').focus({ preventScroll: true });
}

function choose(key) {
  if (key === state.attack && state.scene) return;
  state.attack = key;
  for (const tab of $('attacks').children) {
    tab.setAttribute('aria-checked', String(tab.dataset.key === key));
    tab.tabIndex = tab.dataset.key === key ? 0 : -1;
  }
  if (state.ready) load();
}

const row = (i) => $('log').children[i];
function logRow(i) {
  const e = strip.all()[i], over = e.risk >= state.scene.threshold;
  const tr = el('tr', { onclick: () => show(i) },
    el('td', {}, el('button', { type: 'button', 'aria-label': `Explain the event at ${clock(e.event.t)}` }, `${day(e.event.t)} ${clock(e.event.t)}`)),
    el('td', {}, e.event.entity), el('td', { class: 'opt' }, e.event.city), el('td', { class: 'opt' }, e.event.resource),
    el('td', { class: e.event.ok ? null : 'bad' }, e.event.ok ? 'ok' : 'failed'),
    el('td', { class: `n${over ? ' over' : ''}` }, e.risk.toFixed(1)));
  $('log').append(tr);
}
const scrollLog = () => { $('log-scroll').scrollTop = $('log-scroll').scrollHeight; };

function show(i, reveal = false) {
  const { scene } = state, e = strip.all()[i];
  strip.pick(i, reveal);
  for (const tr of $('log').querySelectorAll('.on')) tr.classList.remove('on');
  row(i)?.classList.add('on');
  if (reveal && row(i)) {
    const box = $('log-scroll'); box.scrollTop = Math.max(0, row(i).offsetTop - box.clientHeight / 2);
  }
  const over = e.risk >= scene.threshold, ev = e.event;
  const verdict = e.attack ? (over ? 'Part of the attack, and flagged.' : 'Part of the attack, but under the alert line.')
    : over ? 'An ordinary event that would be a false alarm.' : 'An ordinary event.';
  $('why').replaceChildren(
    el('h2', { class: 'small-title' }, `Why this event scored ${e.risk.toFixed(1)}`),
    el('p', { class: 'facts' }, `${ev.entity}, ${day(ev.t)} at ${clock(ev.t)}, from ${ev.city}. ${verdict}`),
    e.why.length ? points(e.why.map((w) => [w.points, w.text]), true)
      : el('ul', { class: 'points' }, el('li', {}, el('b', {}, '0'), el('span', {}, 'No rule fired. The score comes from the forest alone.'))),
    sumBar({ rule: e.rule, forest: e.forest, cold: e.cold, risk: e.risk, line: scene.threshold }));
}

function finish() {
  const { scene } = state, first = scene.past.length;
  const attacks = scene.live.map((e, i) => ({ ...e, i: i + first })).filter((e) => e.attack);
  const at = attacks.findIndex((e) => e.risk >= scene.threshold);
  const box = $('verdict');
  state.done = true;
  if (at >= 0) {
    const caught = attacks[at], flagged = attacks.filter((e) => e.risk >= scene.threshold).length;
    const later = span(caught.event.t - attacks[0].event.t);
    box.className = 'verdict caught';
    box.replaceChildren(
      attacks.length === 1 ? 'Caught. ' : at === 0 ? `Caught on the first of ${attacks.length} attack events. ` : `Caught on event ${at + 1} of ${attacks.length}, ${later} in. `,
      el('span', {}, attacks.length === 1 ? 'The one attack event crossed the alert line. The reasons are below.'
        : `${flagged === attacks.length ? `All ${flagged}` : `${flagged} of the ${attacks.length}`} crossed the alert line. The reasons are below.`));
    show(caught.i, true);
  } else {
    box.className = 'verdict';
    box.replaceChildren('Not caught. ', el('span', {}, SLOW.includes(state.attack)
      ? 'No event crossed the alert line. Each visit looks ordinary by itself, and this is the detector\'s known blind spot.'
      : 'No event crossed the alert line this time. Try another account and compare.'));
    show(attacks.reduce((a, b) => (b.risk > a.risk ? b : a)).i, true);
  }
  buttons('Run it again');
}

async function play() {
  if (state.done || strip.shown > state.scene.past.length) {      // replay
    strip.load(state.scene, 'Attack starts');
    while ($('log').children.length > state.scene.past.length) $('log').lastChild.remove();
    $('verdict').textContent = ''; $('verdict').className = 'verdict';
  }
  state.done = false;
  const token = ++state.playing, n = state.scene.live.length;
  const beat = calm() ? 0 : Math.max(150, Math.min(650, 7000 / n));
  state.hurry = false;
  buttons('Running', true);
  for (let k = 0; k < n; k++) {
    if (token !== state.playing) return;
    const i = strip.push(state.hurry ? 0 : beat);
    logRow(i); scrollLog(); show(i);
    if (!state.hurry && beat) await new Promise((r) => { state.wake = r; setTimeout(r, beat); });
  }
  if (token === state.playing) finish();
}

$('go').addEventListener('click', play);
$('skip').addEventListener('click', () => { state.hurry = true; state.wake?.(); });
$('other').addEventListener('click', async () => {
  state.picks[state.attack] = (state.picks[state.attack] ?? 0) + 1;
  await load(); play();
});

export function waiting(stage, done) {
  $('loading').hidden = false; $('loading-text').textContent = stage; $('loading-bar').value = done;
}
export async function start() {
  state.ready = true; state.picks = {};
  await load();
  $('loading').hidden = true;
}
export function failed(message) {
  $('loading').hidden = false; $('loading-bar').hidden = true;
  $('loading-text').textContent = `The live demo could not start in this browser (${message}). The recorded results below still work.`;
}
tabs();
$('what').textContent = ATTACKS.find(([k]) => k === state.attack)[1];
