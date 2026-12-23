// Port of code/data_generator.py: 245 entities, 14 days, seven planted attacks.
import { createRandom } from './random.js';
import { CITY_NAMES, haversineKm } from './geo.js';

export const DAY = 86400000, HOUR = 3600000, MINUTE = 60000;
export const SIM_START = Date.UTC(2026, 6, 1);
export const SIM_DAYS = 14;

const N_USERS = 150, N_SERVICES = 20, N_DEVICES = 60, N_COLD = 15;
const AUTH_METHODS = ['password', 'token', 'certificate', 'biometric', 'sso'];
const RESOURCES = Array.from({ length: 120 }, (_, i) => `resource_${String(i + 1).padStart(3, '0')}`);
const OS_LIST = ['Windows11', 'Windows10', 'Ubuntu22.04', 'macOS14', 'iOS17', 'Android14',
  'FirmwareA_v2.3', 'FirmwareB_v1.9'];
const PRIVILEGED = ['escalate_priv', 'create_admin', 'disable_logging', 'dump_credentials',
  'modify_acl', 'read_secrets', 'delete_logs'];
const COMMANDS = {
  user: ['list_files', 'read_file', 'edit_doc', 'download', 'search', 'share_link'],
  service_account: ['api_call', 'read_db', 'write_db', 'batch_job', 'sync', 'publish'],
  edge_device: ['heartbeat', 'telemetry_push', 'config_read', 'status_report', 'ota_check'],
};

// ---- fake identifiers ------------------------------------------------------
const hex = (r) => r.int(0, 255).toString(16).padStart(2, '0');
const mac = (r) => Array.from({ length: 6 }, () => hex(r)).join(':');
// Documentation-only address ranges would repeat too fast for thousands of
// addresses, so these are random and mean nothing.
const ipv4 = (r) => `${r.int(11, 223)}.${r.int(0, 255)}.${r.int(0, 255)}.${r.int(1, 254)}`;
const device = (r, type) => (type === 'service_account' ? `svc_host_${mac(r)}` : `${r.choice(OS_LIST)}_${mac(r)}`);

function altCities(r, home, n) {
  const others = CITY_NAMES.filter((c) => c !== home);
  const near = others.filter((c) => haversineKm(home, c) < 3000);
  const out = [];
  for (let i = 0; i < n; i++) {
    let pool = near.length && r.random() < 0.75 ? near : others;
    pool = pool.filter((c) => !out.includes(c));
    if (!pool.length) pool = others.filter((c) => !out.includes(c));
    if (!pool.length) break;
    out.push(r.choice(pool));
  }
  return out;
}

const pad = (n, w) => String(n).padStart(w, '0');

export function buildEntities(r) {
  const list = [];
  for (let i = 0; i < N_USERS; i++) {
    const home = r.choice(CITY_NAMES);
    const night = r.random() < 0.08;
    const n = r.weighted([1, 2, 3], [0.55, 0.35, 0.1]);
    list.push({
      id: `user_${pad(i, 4)}`, type: 'user', home,
      alt: altCities(r, home, r.weighted([0, 1, 2], [0.45, 0.4, 0.15])),
      tripRate: r.uniform(0, 0.1),
      hourMean: night ? r.uniform(1.5, 5.5) : r.uniform(8.5, 18.5), hourStd: r.uniform(1.2, 2.8),
      vocab: r.sample(RESOURCES, r.int(4, 12)),
      auth: r.choice(AUTH_METHODS), fallback: r.choice(AUTH_METHODS),
      devices: Array.from({ length: n }, () => device(r, 'user')),
      weights: Array.from({ length: n }, () => r.random() + 0.2).sort((a, b) => b - a),
      refreshDay: r.random() < 0.12 ? r.int(4, SIM_DAYS - 2) : null, refreshDevice: device(r, 'user'),
      admin: r.random() < 0.05, failProb: r.uniform(0.01, 0.05),
      durMu: r.uniform(5.4, 6.6), durSigma: r.uniform(0.35, 0.8),
      multi: r.uniform(0.05, 0.25), batch: 0, perDay: r.uniform(2, 5.5),
    });
  }
  for (let i = 0; i < N_SERVICES; i++) {
    const home = r.choice(CITY_NAMES);
    const n = r.weighted([1, 2], [0.7, 0.3]);
    list.push({
      id: `svc_${pad(i, 4)}`, type: 'service_account', home,
      alt: r.random() < 0.5 ? altCities(r, home, 1) : [], tripRate: r.uniform(0, 0.05),
      vocab: r.sample(RESOURCES, r.int(3, 10)),
      auth: r.choice(['token', 'certificate']), fallback: 'token',
      devices: Array.from({ length: n }, () => device(r, 'service_account')), weights: [1, 0.35],
      refreshDay: r.random() < 0.15 ? r.int(4, SIM_DAYS - 2) : null, refreshDevice: device(r, 'service_account'),
      admin: r.random() < 0.3, failProb: r.uniform(0.005, 0.03),
      durMu: r.uniform(4, 5.5), durSigma: r.uniform(0.3, 0.7),
      multi: r.uniform(0.15, 0.4), batch: r.uniform(0.05, 0.15), perDay: r.uniform(14, 30),
    });
  }
  for (let i = 0; i < N_DEVICES; i++) {
    const home = r.choice(CITY_NAMES);
    const mobile = r.random() < 0.25;
    const n = r.weighted([1, 2], [0.8, 0.2]);
    list.push({
      id: `dev_${pad(i, 4)}`, type: 'edge_device', home,
      alt: mobile ? altCities(r, home, r.int(1, 2)) : [], tripRate: mobile ? r.uniform(0.05, 0.2) : 0,
      vocab: r.sample(RESOURCES, r.int(2, 6)), auth: 'certificate', fallback: 'token',
      devices: Array.from({ length: n }, () => device(r, 'edge_device')), weights: [1, 0.25],
      refreshDay: r.random() < 0.1 ? r.int(4, SIM_DAYS - 2) : null, refreshDevice: device(r, 'edge_device'),
      admin: false, failProb: r.uniform(0.005, 0.04),
      durMu: r.uniform(3.5, 5), durSigma: r.uniform(0.3, 0.7),
      multi: r.uniform(0.02, 0.1), batch: 0, perDay: r.uniform(18, 55),
    });
  }
  return list;
}

// ---- one session -----------------------------------------------------------
function trips(p, r) {
  const plan = new Map();
  if (!p.alt.length) return plan;
  let day = 0;
  while (day < SIM_DAYS) {
    if (r.random() < p.tripRate) {
      const city = r.choice(p.alt), length = r.int(2, 4);
      for (let d = day; d < Math.min(day + length, SIM_DAYS); d++) plan.set(d, city);
      day += length + r.int(1, 3);
    } else day += 1;
  }
  return plan;
}

export function deviceFor(p, day, r) {
  if (p.refreshDay !== null && day >= p.refreshDay && r.random() < 0.85) return p.refreshDevice;
  return r.weighted(p.devices, p.weights);
}

function hourFor(p, r, onTrip) {
  if (p.type !== 'user') return r.uniform(0, 23.98);
  let hour = r.gauss(p.hourMean, p.hourStd);
  if (onTrip) hour += r.uniform(-2, 3);
  return Math.min(23.98, Math.max(0, hour));
}

function commands(p, r, privileged = false) {
  const pool = COMMANDS[p.type];
  const seq = ['login', ...Array.from({ length: r.int(2, 8) }, () => r.choice(pool))];
  if (privileged) seq.splice(r.int(1, seq.length), 0, r.choice(PRIVILEGED));
  if (r.random() < 0.9) seq.push('logout');
  return seq;
}

function resourceCount(p, r) {
  if (p.type === 'service_account' && r.random() < p.batch) return r.int(6, 14);
  return r.random() < p.multi ? r.int(2, 5) : 1;
}

const duration = (p, r) => Math.trunc(Math.max(3, r.lognormal(p.durMu, p.durSigma)));

const event = (p, t, city, resource, nRes, auth, ok, dur, cmds, dev, ip, label) => ({
  entity: p.id, type: p.type, t, ip, city, resource, nRes, auth, ok, dur, cmds, device: dev, label,
});

function network(p, r, egress) {
  p.homeIps = Array.from({ length: r.int(1, 3) }, () => ipv4(r));
  p.corpIp = r.choice(egress);
  p.corpShare = p.type === 'edge_device' ? 0 : r.uniform(0.35, 0.75);
}

export function normalSession(p, day, r, rows, trip = null, tripIp = null) {
  let t = SIM_START + day * DAY + hourFor(p, r, trip !== null) * HOUR;
  const city = trip ?? p.home;
  const nRes = resourceCount(p, r);
  const resource = r.choice(p.vocab);
  const dev = deviceFor(p, day, r);
  const auth = r.random() > 0.05 ? p.auth : p.fallback;
  const ip = tripIp ?? (r.random() < p.corpShare ? p.corpIp : r.choice(p.homeIps));
  const privileged = p.admin && r.random() < 0.12;
  if (r.random() < p.failProb) {
    const n = r.int(1, 3);
    for (let k = 0; k < n; k++) {
      rows.push(event(p, t + k * r.uniform(5, 40) * 1000, city, resource, 1, auth, false,
        r.int(2, 30), ['login'], dev, ip, 'normal'));
    }
    t += r.uniform(45, 180) * 1000;
  }
  rows.push(event(p, t, city, resource, nRes, auth, true, duration(p, r),
    commands(p, r, privileged), dev, ip, 'normal'));
}

function normalTraffic(entities, r, rows) {
  const egress = Array.from({ length: 4 }, () => ipv4(r));
  for (const p of entities) {
    const plan = trips(p, r);
    network(p, r, egress);
    for (let day = 0; day < SIM_DAYS; day++) {
      const n = r.poisson(p.perDay);
      const trip = plan.get(day) ?? null;
      const tripIp = trip ? ipv4(r) : null;
      for (let i = 0; i < n; i++) normalSession(p, day, r, rows, trip, tripIp);
    }
  }
}

// ---- attacks ---------------------------------------------------------------
// Each recipe writes one incident. `at` is the start time in milliseconds.
const outside = (p) => RESOURCES.filter((x) => !p.vocab.includes(x));
const dayOf = (t) => Math.floor((t - SIM_START) / DAY);

export const ATTACKS = {
  brute_force(p, at, r, rows) {
    const ip = ipv4(r), dev = device(r, 'user'), city = r.choice(CITY_NAMES), n = r.int(9, 26);
    for (let k = 0; k < n; k++) {
      rows.push(event(p, at + k * r.uniform(1.5, 6) * 1000, city, r.choice(p.vocab), 1, p.auth, false,
        r.int(1, 6), ['login'], dev, ip, 'brute_force'));
    }
  },
  impossible_travel(p, at, r, rows) {
    let far = null, best = -1;
    for (const c of CITY_NAMES) {
      if (c === p.home) continue;
      const v = haversineKm(p.home, c) * r.uniform(0.6, 1);
      if (v > best) { best = v; far = c; }
    }
    const dev = deviceFor(p, dayOf(at), r);
    // The departure is an ordinary session and stays labelled normal.
    rows.push(event(p, at, p.home, r.choice(p.vocab), 1, p.auth, true, r.int(60, 600),
      commands(p, r), dev, ipv4(r), 'normal'));
    rows.push(event(p, at + r.uniform(8, 75) * MINUTE, far, r.choice(p.vocab), r.int(1, 3), p.auth, true,
      r.int(60, 600), commands(p, r), dev, ipv4(r), 'impossible_travel'));
  },
  credential_stuffing(users, at, r, rows) {
    const ips = Array.from({ length: r.int(2, 4) }, () => ipv4(r));
    const city = r.choice(CITY_NAMES);
    for (const p of r.sample(users, r.int(18, 32))) {
      rows.push(event(p, at + r.uniform(0, 900) * 1000, city, r.choice(p.vocab), 1, p.auth, r.random() < 0.06,
        r.int(1, 8), ['login'], device(r, 'user'), r.choice(ips), 'credential_stuffing'));
    }
  },
  lateral_movement(p, at, r, rows) {
    const targets = r.sample(outside(p), r.int(7, 15));
    const ip = ipv4(r), dev = deviceFor(p, dayOf(at), r);
    targets.forEach((resource, j) => {
      rows.push(event(p, at + j * r.uniform(1.5, 5) * MINUTE, p.home, resource, r.int(1, 3), p.auth, true,
        r.int(20, 240), commands(p, r, j % 4 === 0), dev, ip, 'lateral_movement'));
    });
  },
  device_spoofing(p, at, r, rows) {
    const away = r.choice(CITY_NAMES.filter((c) => c !== p.home));
    rows.push(event(p, at, away, r.choice(p.vocab), r.int(1, 4), r.choice(AUTH_METHODS), true,
      r.int(10, 150), commands(p, r, r.random() < 0.3), device(r, 'user'), ipv4(r), 'device_spoofing'));
  },
  low_and_slow_exfil(p, startDay, r, rows, active = r.int(6, SIM_DAYS)) {
    const targets = r.sample(outside(p), r.int(3, 6));
    const dev = deviceFor(p, startDay, r), ip = ipv4(r);
    for (let d = 0; d < active; d++) {
      rows.push(event(p, SIM_START + (startDay + d) * DAY + r.uniform(1, 4.5) * HOUR, p.home, r.choice(targets), 1,
        p.auth, true, r.int(120, 500), commands(p, r), dev, ip, 'low_and_slow_exfil'));
    }
  },
  insider_drift(p, firstDay, r, rows, lastDay = SIM_DAYS, chance = 0.45) {
    const targets = r.sample(outside(p), 4), dev = p.devices[0], ip = ipv4(r);
    for (let d = firstDay; d < lastDay; d++) {
      if (r.random() >= chance) continue;
      rows.push(event(p, SIM_START + d * DAY + hourFor(p, r, false) * HOUR, p.home, r.choice(targets), r.int(1, 3),
        p.auth, true, r.int(60, 400), commands(p, r), dev, ip, 'insider_drift'));
    }
  },
};

function plantAttacks(entities, r, rows) {
  const users = entities.filter((e) => e.type === 'user');
  const machines = entities.filter((e) => e.type !== 'user');
  const when = (maxHour) => SIM_START + r.int(0, SIM_DAYS - 1) * DAY + r.uniform(0, maxHour) * HOUR;
  for (let i = 0; i < 7; i++) ATTACKS.brute_force(r.choice(entities), when(23), r, rows);
  for (let i = 0; i < 42; i++) ATTACKS.impossible_travel(r.choice(entities), when(21), r, rows);
  for (let i = 0; i < 3; i++) ATTACKS.credential_stuffing(users, when(23), r, rows);
  for (let i = 0; i < 10; i++) ATTACKS.lateral_movement(r.choice(entities), when(22), r, rows);
  for (let i = 0; i < 34; i++) ATTACKS.device_spoofing(r.choice(machines), when(23), r, rows);
  for (let i = 0; i < 8; i++) {
    const active = r.int(6, SIM_DAYS);
    ATTACKS.low_and_slow_exfil(r.choice(entities), r.int(0, SIM_DAYS - active), r, rows, active);
  }
  for (let i = 0; i < 12; i++) ATTACKS.insider_drift(r.choice(entities), SIM_DAYS / 2, r, rows);
}

function newcomers(r, rows) {
  const names = { user: 'newuser', service_account: 'newsvc', edge_device: 'newdev' };
  const out = [];
  for (let i = 0; i < N_COLD; i++) {
    const type = r.choice(Object.keys(names));
    const p = {
      id: `${names[type]}_${pad(i, 3)}`, type, home: r.choice(CITY_NAMES), alt: [], tripRate: 0,
      hourMean: r.uniform(9, 18), hourStd: 1.5, vocab: r.sample(RESOURCES, r.int(2, 6)),
      auth: r.choice(AUTH_METHODS), fallback: 'password', devices: [device(r, type)], weights: [1],
      refreshDay: null, refreshDevice: '', admin: false, failProb: 0.02, durMu: 5.5, durSigma: 0.5,
      multi: 0.15, batch: 0, perDay: 3, cold: true,
    };
    const ip = ipv4(r);
    const n = r.int(1, 5);
    for (let k = 0; k < n; k++) {
      const t = SIM_START + r.int(SIM_DAYS - 2, SIM_DAYS - 1) * DAY + hourFor(p, r, false) * HOUR;
      rows.push(event(p, t, p.home, r.choice(p.vocab), resourceCount(p, r), p.auth, true, duration(p, r),
        commands(p, r), p.devices[0], ip, 'normal'));
    }
    out.push(p);
  }
  return out;
}

export function buildWorld(seed) {
  const r = createRandom(seed);
  const rows = [];
  const entities = buildEntities(r);
  normalTraffic(entities, r, rows);
  plantAttacks(entities, createRandom(seed + 7), rows);
  const cold = newcomers(createRandom(seed + 11), rows);
  rows.forEach((e, i) => { e.i = i; });
  rows.sort((a, b) => a.t - b.t || a.i - b.i);
  rows.forEach((e) => { delete e.i; });
  return { entities, cold, events: rows };
}
