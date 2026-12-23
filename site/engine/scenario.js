// Attack an account that the detector has watched for 14 days, and score each
// new event the moment it arrives. Nothing is precomputed: the events are drawn
// fresh from the project's attack recipes and pushed through the same state.
import { ATTACKS, normalSession, SIM_START, SIM_DAYS, DAY, HOUR } from './world.js';
import { N_FEATURES, F, modal } from './features.js';
import { scoreEvent } from './detector.js';
import { createRandom } from './random.js';

const LEAD_IN = 14;                                 // ordinary events shown first
const SLOW_DAYS = 8;

export const TARGET_KIND = {
  brute_force: 'user', credential_stuffing: 'many', impossible_travel: 'user', lateral_movement: 'user',
  device_spoofing: 'machine', low_and_slow_exfil: 'user', insider_drift: 'user',
};

function candidates(run, kind) {
  const settled = run.world.entities.filter((p) => (run.store.entities.get(p.id)?.seen ?? 0) >= 30);
  return settled.filter((p) => (kind === 'machine' ? p.type !== 'user' : p.type === 'user'));
}

export function describe(run, id) {
  const s = run.store.entities.get(id);
  const p = run.world.entities.find((e) => e.id === id);
  const sd = Math.sqrt(s.hourM2 / s.hourN);
  return {
    id, type: p.type, seen: s.seen, city: modal(s.cities), cityShare: s.cities.get(modal(s.cities)) / s.seen,
    cities: s.cities.size, devices: s.devices.size, resources: s.resources.size,
    hour: s.hourMean, hourSd: sd, auth: [...s.auths],
  };
}

export function prepare(run, attack, pick = 0) {
  const kind = TARGET_KIND[attack];
  const r = createRandom(run.seed * 1009 + pick * 7919 + 17);
  let pool = candidates(run, kind);
  // The first account shown is a plain one: one device, one usual city.
  if (pick === 0) {
    const plain = pool.filter((p) => run.store.entities.get(p.id).devices.size === 1
      && run.store.entities.get(p.id).cities.size <= 2);
    if (plain.length) pool = plain;
  }
  const target = kind === 'many' ? null : r.choice(pool);
  const at = SIM_START + SIM_DAYS * DAY + r.uniform(9, 17) * HOUR;
  const rows = [];
  if (attack === 'credential_stuffing') {
    ATTACKS.credential_stuffing(run.world.entities.filter((e) => e.type === 'user'), at, r, rows);
  } else if (attack === 'low_and_slow_exfil' || attack === 'insider_drift') {
    if (attack === 'low_and_slow_exfil') ATTACKS.low_and_slow_exfil(target, SIM_DAYS, r, rows, SLOW_DAYS);
    else ATTACKS.insider_drift(target, SIM_DAYS, r, rows, SIM_DAYS + SLOW_DAYS + 2, 0.8);
    const last = Math.max(...rows.map((e) => e.t));
    // The account keeps doing its ordinary work in between.
    for (let d = SIM_DAYS; d < SIM_DAYS + SLOW_DAYS + 2; d++) {
      const n = r.poisson(Math.min(target.perDay, 3));
      const day = [];
      for (let i = 0; i < n; i++) normalSession(target, d, r, day);
      rows.push(...day.filter((e) => e.t < last));
    }
  } else {
    ATTACKS[attack](target, at, r, rows);
  }
  rows.sort((a, b) => a.t - b.t);

  // Ordinary history for the first stretch of paper, already scored in the run.
  const involved = new Set(rows.map((e) => e.entity));
  const past = [];
  const { events } = run.world;
  for (let i = events.length - 1; i >= 0 && past.length < LEAD_IN; i--) {
    if (!involved.has(events[i].entity) || events[i].label !== 'normal') continue;
    if (kind === 'many') involved.delete(events[i].entity);
    past.unshift(i);
  }
  return {
    attack, kind, target: target ? describe(run, target.id) : null, accounts: new Set(rows.map((e) => e.entity)).size,
    past: past.map((i) => ({
      event: events[i], attack: false, past: true, ...scoreEvent(run.X, i * N_FEATURES, run.forest),
    })),
    rows,
  };
}

export function play(run, scene) {
  const saved = run.store.snapshot(scene.rows);
  const x = new Float64Array(N_FEATURES);
  const scored = scene.rows.map((event) => {
    run.store.process(event, x);
    return { event, attack: event.label !== 'normal', past: false, ...scoreEvent(x, 0, run.forest),
      speed: x[F.geo_velocity_kmph] };
  });
  run.store.restore(saved);
  return scored;
}
