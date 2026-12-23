// Port of code/features.py. One rule: read state, emit the row, then update state.
import { haversineKm } from './geo.js';

export const FEATURES = [
  'hour_of_day', 'day_of_week', 'is_off_hours', 'hour_z', 'time_since_last_event_min',
  'entity_seen_count', 'is_cold_start', 'new_resource_flag', 'new_ip_for_entity', 'geo_is_new',
  'entity_distinct_cities', 'fp_is_new', 'fp_is_non_modal', 'entity_distinct_fps', 'auth_method_is_new',
  'geo_km_from_home', 'geo_velocity_kmph', 'auth_result_fail', 'entity_fail_count_10min',
  'ip_fail_count_5min', 'ip_distinct_entities_10min', 'ip_distinct_entities_60min', 'ip_seen_count',
  'session_duration', 'session_duration_z', 'resources_touched_session', 'resource_breadth_1h',
  'novel_resource_breadth_1h', 'privileged_cmd_flag', 'cmd_seq_len', 'cmd_distinct_len',
];
export const F = Object.fromEntries(FEATURES.map((name, i) => [name, i]));
export const N_FEATURES = FEATURES.length;

const PRIVILEGED = new Set(['escalate_priv', 'create_admin', 'disable_logging', 'dump_credentials',
  'modify_acl', 'read_secrets', 'delete_logs']);
export const COLD_START_EVENTS = 5;
const VELOCITY_CAP = 50000;
const MIN = 60000, HOUR = 3600000, DAY = 86400000;

const newEntity = () => ({
  seen: 0, resources: new Set(), cities: new Map(), devices: new Map(), auths: new Set(), ips: new Set(),
  lastT: null, lastCity: null, durN: 0, durMean: 0, durM2: 0, hourN: 0, hourMean: 0, hourM2: 0,
  fails: [], touches: [],
});
const newIp = () => ({ seen: 0, fails: [], entities: [] });

const prune = (list, cutoff) => {
  let n = 0;
  while (n < list.length && list[n].t < cutoff) n++;
  if (n) list.splice(0, n);
};
const bump = (map, key) => map.set(key, (map.get(key) ?? 0) + 1);
export function modal(map) {                         // first inserted wins ties, as in Counter
  let best = null, count = -1;
  for (const [key, n] of map) if (n > count) { best = key; count = n; }
  return best;
}
const clip = (x) => Math.max(-10, Math.min(10, x));

export class FeatureStore {
  constructor() { this.entities = new Map(); this.ips = new Map(); }

  entity(id) {
    let s = this.entities.get(id);
    if (!s) this.entities.set(id, s = newEntity());
    return s;
  }

  ip(addr) {
    let s = this.ips.get(addr);
    if (!s) this.ips.set(addr, s = newIp());
    return s;
  }

  // Writes 31 values for `e` into out[offset..], using only what came before it.
  process(e, out, offset = 0) {
    const s = this.entity(e.entity), net = this.ip(e.ip), t = e.t;
    const hour = Math.floor((t % DAY) / HOUR);
    const weekday = (Math.floor(t / DAY) + 3) % 7;                    // Monday = 0

    // ---- read ----
    const newResource = !s.resources.has(e.resource);
    const homeCity = s.cities.size ? modal(s.cities) : null;
    const mainDevice = s.devices.size ? modal(s.devices) : null;
    const newDevice = s.devices.size > 0 && !s.devices.has(e.device);

    let velocity = 0, gap = 0;
    if (s.lastT !== null) {
      const hours = (t - s.lastT) / HOUR;
      gap = hours * 60;
      const km = haversineKm(e.city, s.lastCity);
      if (hours > 1e-9) velocity = Math.min(km / hours, VELOCITY_CAP);
      else if (km > 0) velocity = VELOCITY_CAP;
    }
    const durZ = s.durN >= 3 ? (e.dur - s.durMean) / (Math.sqrt(s.durM2 / s.durN) + 1e-6) : 0;
    const hourZ = s.hourN >= 3 ? (hour - s.hourMean) / (Math.sqrt(s.hourM2 / s.hourN) + 1e-6) : 0;

    prune(s.fails, t - 10 * MIN);
    prune(net.fails, t - 5 * MIN);
    prune(net.entities, t - 60 * MIN);
    const in60 = new Set([e.entity]), in10 = new Set([e.entity]);
    for (const x of net.entities) { in60.add(x.id); if (x.t >= t - 10 * MIN) in10.add(x.id); }

    prune(s.touches, t - HOUR);
    const breadth = new Set([e.resource]), novel = new Set();
    for (const x of s.touches) { breadth.add(x.r); if (x.novel) novel.add(x.r); }
    if (newResource) novel.add(e.resource);

    const row = [
      hour, weekday, hour < 5 || hour >= 23 ? 1 : 0, clip(hourZ), gap,
      s.seen, s.seen < COLD_START_EVENTS ? 1 : 0, newResource ? 1 : 0, s.ips.has(e.ip) ? 0 : 1,
      homeCity !== null && e.city !== homeCity ? 1 : 0,
      s.cities.size, newDevice ? 1 : 0, mainDevice !== null && e.device !== mainDevice ? 1 : 0, s.devices.size,
      s.auths.size > 0 && !s.auths.has(e.auth) ? 1 : 0,
      homeCity !== null ? haversineKm(e.city, homeCity) : 0, velocity, e.ok ? 0 : 1, s.fails.length,
      net.fails.length, in10.size, in60.size, net.seen,
      e.dur, clip(durZ), e.nRes, breadth.size,
      novel.size, e.cmds.some((c) => PRIVILEGED.has(c)) ? 1 : 0, e.cmds.length, new Set(e.cmds).size,
    ];
    for (let i = 0; i < N_FEATURES; i++) out[offset + i] = row[i];

    // ---- then update ----
    s.seen++;
    s.resources.add(e.resource); bump(s.cities, e.city); bump(s.devices, e.device);
    s.auths.add(e.auth); s.ips.add(e.ip);
    s.lastT = t; s.lastCity = e.city;
    let d = e.dur - s.durMean;                                        // Welford
    s.durMean += d / ++s.durN; s.durM2 += d * (e.dur - s.durMean);
    d = hour - s.hourMean;
    s.hourMean += d / ++s.hourN; s.hourM2 += d * (hour - s.hourMean);
    s.touches.push({ t, r: e.resource, novel: newResource });
    net.entities.push({ t, id: e.entity });
    net.seen++;
    if (!e.ok) { s.fails.push({ t }); net.fails.push({ t }); }
  }

  // Copy the state an experiment will touch, so it can be put back afterwards.
  snapshot(events) {
    const saved = { entities: new Map(), ips: new Map() };
    for (const e of events) {
      if (!saved.entities.has(e.entity)) saved.entities.set(e.entity, structuredClone(this.entities.get(e.entity)));
      if (!saved.ips.has(e.ip)) saved.ips.set(e.ip, structuredClone(this.ips.get(e.ip)));
    }
    return saved;
  }

  restore(saved) {
    for (const kind of ['entities', 'ips']) {
      for (const [key, state] of saved[kind]) {
        if (state) this[kind].set(key, state); else this[kind].delete(key);
      }
    }
  }
}

export function buildFeatures(events, onProgress) {
  const X = new Float64Array(events.length * N_FEATURES);
  const store = new FeatureStore();
  for (let i = 0; i < events.length; i++) {
    store.process(events[i], X, i * N_FEATURES);
    if (onProgress && i % 4000 === 0) onProgress(i / events.length);
  }
  return { X, store };
}
