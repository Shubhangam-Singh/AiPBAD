export const $ = (id) => document.getElementById(id);

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'style') Object.assign(node.style, value);
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

export function svg(tag, props = {}, ...children) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(props)) if (value !== undefined && value !== null) node.setAttribute(key, value);
  node.append(...children.flat().filter(Boolean));
  return node;
}

// Redraws a box without losing the keyboard's place: focus returns to the button with the same words, or its neighbour.
export function redraw(box, draw) {
  const words = box.contains(document.activeElement) ? document.activeElement.textContent : null;
  draw();
  if (words === null) return;
  const open = [...box.querySelectorAll('button:not(:disabled)')];
  (open.find((b) => b.textContent === words) ?? open[0])?.focus({ preventScroll: true });
}

export const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
export const int = (n) => Math.round(n).toLocaleString('en-US');
export const pct = (x, d = 0) => `${(x * 100).toFixed(d)}%`;

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const two = (n) => String(n).padStart(2, '0');
// The logs carry no time zone, so times are handled as UTC throughout.
export const day = (t) => { const d = new Date(t); return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`; };
export const weekday = (t) => DAYS[new Date(t).getUTCDay()];
export const clock = (t, seconds = true) => {
  const d = new Date(t);
  return `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}${seconds ? `:${two(d.getUTCSeconds())}` : ''}`;
};

export function span(ms) {
  const s = Math.round(ms / 1000);
  if (s < 90) return `${s} second${s === 1 ? '' : 's'}`;
  if (s < 5400) return `${Math.round(s / 60)} minutes`;
  if (s < 129600) return `${Math.round(s / 3600)} hours`;
  return `${Math.round(s / 86400)} days`;
}

export const ATTACK_NAMES = {
  brute_force: 'Brute force', credential_stuffing: 'Credential stuffing', impossible_travel: 'Impossible travel',
  lateral_movement: 'Lateral movement', device_spoofing: 'Device spoofing', low_and_slow_exfil: 'Slow data theft',
  insider_drift: 'Insider drift', uncertain: 'Uncertain', normal: 'Not an attack',
};
export const CLASS_ORDER = ['credential_stuffing', 'impossible_travel', 'device_spoofing', 'brute_force',
  'lateral_movement', 'insider_drift', 'low_and_slow_exfil'];
export const KINDS = { user: 'person', service_account: 'service', edge_device: 'device' };

export const sentence = (s) => s.charAt(0).toUpperCase() + s.slice(1);
// The project's sentences, with its " - " written as a comma for reading.
export const reasonText = (s) => `${sentence(s).replace(' - ', ', ')}.`;

export function points(list, cap = false) {
  const total = list.reduce((sum, [p]) => sum + p, 0);
  return el('ul', { class: 'points' },
    list.map(([p, text]) => el('li', {}, el('b', {}, p ? `+${p}` : '0'), el('span', {}, reasonText(text)))),
    cap && total > 100 ? el('li', {}, el('b', {}, '100'), el('span', {}, `The points add up to ${total}. The score stops at 100.`)) : null);
}

// rules x 0.55 + forest x 0.45 drawn as one bar on the 0-100 scale
export function sumBar({ rule, forest, cold, risk, line }) {
  const r = 0.55 * rule, f = 0.45 * forest;
  return el('div', { class: 'sum' },
    el('div', { class: 'sumbar', role: 'img', 'aria-label': `Risk ${risk.toFixed(1)} of 100` },
      el('i', { class: 'r', style: { width: `${r}%` } }), el('i', { class: 'f', style: { width: `${f}%` } }),
      cold ? el('i', { class: 'c', style: { width: '5%' } }) : null,
      line ? el('i', { class: 't', style: { left: `${line}%` } }) : null),
    el('p', {}, el('span', { class: 'key r' }), 'Rules ', el('b', {}, String(+rule.toFixed(1))), ' × 0.55, plus ',
      el('span', { class: 'key f' }), 'forest ', el('b', {}, forest.toFixed(1)), ' × 0.45',
      cold ? [', plus ', el('span', { class: 'key c' }), '5 for a new account'] : null,
      ', makes ', el('b', {}, risk.toFixed(1)), line ? `. The red mark is the alert line, ${line.toFixed(1)}.` : '.'));
}
