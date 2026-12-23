// Port of rule_score() in code/detection_model.py. Same thresholds, same points,
// same sentences. Each reason also carries the points it added.
import { F } from './features.js';

const n0 = (x) => Math.round(x).toLocaleString('en-US');

export function ruleScore(X, o = 0, gate = true) {
  const v = (name) => X[o + F[name]];
  const why = [];
  let score = 0;
  const add = (points, text) => { score += points; why.push({ points, text }); };

  const baseline = v('entity_seen_count') >= 5 || !gate;
  if (!baseline) {
    add(0, `entity has only ${v('entity_seen_count')} prior observations - novelty signals suppressed as unreliable`);
  }

  const ipFails = v('ip_fail_count_5min'), acctFails = v('entity_fail_count_10min');
  if (ipFails >= 5) add(Math.min(30, 3 * ipFails), `${ipFails} failed authentications from this source IP within 5 minutes`);
  if (acctFails >= 4) add(Math.min(22, 3 * acctFails), `${acctFails} failed authentications for this account within 10 minutes`);

  const fan10 = v('ip_distinct_entities_10min'), fan60 = v('ip_distinct_entities_60min'), failed = v('auth_result_fail');
  if (fan10 >= 4 && failed) {
    add(Math.min(28, 3.5 * fan10), `${fan10} distinct accounts attempted from this IP in 10 minutes, and this attempt failed`);
  } else if (fan60 >= 12 && failed) {
    add(14, `${fan60} distinct accounts from this IP in 60 minutes (slow-paced spray)`);
  }

  const speed = v('geo_velocity_kmph');
  if (speed >= 900) add(12, `implied travel speed ${n0(speed)} km/h since previous session (above commercial flight speed)`);
  if (speed >= 2500) add(12, 'implied travel speed is not achievable by any civil aircraft');
  if (speed >= 8000) add(10, 'consecutive sessions are effectively simultaneous on opposite sides of the world');

  const newDevice = v('fp_is_new'), newPlace = v('geo_is_new');
  if (baseline) {
    if (newDevice && v('entity_distinct_fps') <= 1) {
      add(16, 'first ever appearance of a second device for an entity that has only ever used one');
    } else if (newDevice) {
      add(6, 'device fingerprint not previously seen for this entity (entity does use multiple devices)');
    }
    if (newDevice && newPlace) add(12, 'unrecognised device AND unfamiliar location in the same session');
  }

  const novel = v('novel_resource_breadth_1h'), breadth = v('resource_breadth_1h');
  if (baseline && novel >= 3) {
    add(Math.min(40, 12 + 4 * novel), `${novel} never-before-accessed resources touched by this entity within one hour`);
  } else if (baseline && breadth >= 8) {
    add(8, `${breadth} distinct resources in one hour`);
  }

  if (v('privileged_cmd_flag')) {
    if (baseline && (v('new_resource_flag') || newPlace || newDevice)) {
      add(14, 'privileged command issued in a session that is already out of pattern for this entity');
    } else add(4, 'privileged command issued');
  }

  if (baseline && v('new_resource_flag') && (v('is_off_hours') || Math.abs(v('hour_z')) >= 2)) {
    add(10, "first-time access to a resource, outside this entity's normal hours");
  }
  if (baseline && v('auth_method_is_new')) add(6, 'authentication method never previously used by this entity');

  return { score: Math.min(100, score), why };
}
