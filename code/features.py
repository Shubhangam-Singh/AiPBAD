"""
Causal feature engineering.

=============================================================================
THE ONE RULE: score the event, THEN update state.
=============================================================================
Every feature for event i is computed from information observed strictly
before i (for that entity / that IP). There is no centered rolling window, no
full-dataframe groupby, no `.mean()` over a column that includes future rows.

Two reasons this is non-negotiable:

  1. EVALUATION VALIDITY. A "novelty" feature computed with a full-df groupby
     silently encodes the future -- e.g. `nunique()` over an entity's whole
     history tells you about resources it will touch tomorrow. Models trained
     on that look excellent offline and collapse in production.

  2. STREAMING FEASIBILITY. Because every feature is an
     "read running state -> emit -> update running state" operation, this
     module is a direct blueprint for a stream processor: the dicts below map
     one-to-one onto a keyed state store (Flink keyed state / Kafka Streams
     KTable / Redis hash), keyed by entity_id or source_ip. Nothing here needs
     a second pass over history.

`prove_causality()` at the bottom verifies rule 1 mechanically rather than by
assertion: it recomputes features over a truncated prefix of the log and
checks every value for those rows is bit-identical to the full-log run. If any
feature peeked at the future, truncating the future would change it.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque

import numpy as np
import pandas as pd

from paths import DATA

CITIES_LATLON = {
    "Chennai": (13.0827, 80.2707), "Mumbai": (19.0760, 72.8777),
    "Bengaluru": (12.9716, 77.5946), "Delhi": (28.7041, 77.1025),
    "Hyderabad": (17.3850, 78.4867), "Pune": (18.5204, 73.8567),
    "Singapore": (1.3521, 103.8198), "London": (51.5074, -0.1278),
    "New York": (40.7128, -74.0060), "Frankfurt": (50.1109, 8.6821),
    "Moscow": (55.7558, 37.6173), "Lagos": (6.5244, 3.3792),
}

PRIVILEGED_COMMANDS = frozenset({
    "escalate_priv", "create_admin", "disable_logging", "dump_credentials",
    "modify_acl", "read_secrets", "delete_logs",
})

COLD_START_EVENTS = 5      # < this many prior observations => cold start
GEO_VELOCITY_CAP = 50_000.0


def haversine_km(city_a: str, city_b: str) -> float:
    if city_a not in CITIES_LATLON or city_b not in CITIES_LATLON:
        return float("nan")
    lat1, lon1 = CITIES_LATLON[city_a]
    lat2, lon2 = CITIES_LATLON[city_b]
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(a))


def _prune(dq: deque, cutoff) -> None:
    """Drop events older than `cutoff` from the left of a time-ordered deque."""
    while dq and dq[0][0] < cutoff:
        dq.popleft()


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """Single forward pass. Emits one feature row per input event."""
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)

    # ---- per-ENTITY running state (keyed store, entity_id) -----------------
    e_count: dict[str, int] = defaultdict(int)
    e_resources: dict[str, set] = defaultdict(set)
    e_cities: dict[str, Counter] = defaultdict(Counter)
    e_fps: dict[str, Counter] = defaultdict(Counter)
    e_auths: dict[str, Counter] = defaultdict(Counter)
    e_ips: dict[str, set] = defaultdict(set)
    e_last_ts: dict[str, pd.Timestamp] = {}
    e_last_city: dict[str, str] = {}
    e_dur_n: dict[str, int] = defaultdict(int)          # Welford running moments
    e_dur_mean: dict[str, float] = defaultdict(float)
    e_dur_m2: dict[str, float] = defaultdict(float)
    e_hour_n: dict[str, int] = defaultdict(int)
    e_hour_mean: dict[str, float] = defaultdict(float)
    e_hour_m2: dict[str, float] = defaultdict(float)
    e_fails: dict[str, deque] = defaultdict(deque)      # trailing failed auths
    e_touches: dict[str, deque] = defaultdict(deque)    # trailing (ts, resource)

    # ---- per-IP running state (keyed store, source_ip) --------------------
    ip_count: dict[str, int] = defaultdict(int)
    ip_fails: dict[str, deque] = defaultdict(deque)
    ip_entities: dict[str, deque] = defaultdict(deque)  # trailing (ts, entity_id)

    out: list[dict] = []

    for row in df.itertuples(index=False):
        eid, ip, ts = row.entity_id, row.source_ip, row.timestamp
        city, resource, fp = row.geo_location, row.resource_accessed, row.device_fingerprint
        auth_method, auth_result = row.auth_method, row.auth_result
        duration = float(row.session_duration)
        cmds = str(row.command_sequence).split(";")

        # ================= READ STATE (nothing after `ts` is visible) =======
        seen = e_count[eid]

        # -- novelty vs this entity's own observed history --
        new_resource = resource not in e_resources[eid]
        new_ip_for_entity = ip not in e_ips[eid]

        cities = e_cities[eid]
        modal_city = cities.most_common(1)[0][0] if cities else None
        geo_is_new = bool(modal_city is not None and city != modal_city)
        km_from_home = haversine_km(city, modal_city) if modal_city else float("nan")
        distinct_cities = len(cities)

        fps = e_fps[eid]
        modal_fp = fps.most_common(1)[0][0] if fps else None
        fp_is_new = bool(fps and fp not in fps)
        fp_is_non_modal = bool(modal_fp is not None and fp != modal_fp)
        distinct_fps = len(fps)

        auths = e_auths[eid]
        auth_is_new = bool(auths and auth_method not in auths)

        # -- geo velocity between consecutive events for this entity --
        geo_velocity = float("nan")
        mins_since_last = float("nan")
        if eid in e_last_ts:
            dt_h = (ts - e_last_ts[eid]).total_seconds() / 3600.0
            mins_since_last = dt_h * 60.0
            dist = haversine_km(city, e_last_city[eid])
            if not np.isnan(dist):
                if dt_h > 1e-9:
                    geo_velocity = dist / dt_h
                elif dist > 0:
                    geo_velocity = GEO_VELOCITY_CAP   # same instant, different city

        # -- session duration vs this entity's own running distribution --
        if e_dur_n[eid] >= 3:
            sd = math.sqrt(e_dur_m2[eid] / e_dur_n[eid])
            duration_z = (duration - e_dur_mean[eid]) / (sd + 1e-6)
        else:
            duration_z = 0.0

        # -- login hour vs this entity's own running distribution --
        # (a global "off hours" flag mislabels night-shift staff; this is
        #  relative to the entity's own rhythm)
        if e_hour_n[eid] >= 3:
            hsd = math.sqrt(e_hour_m2[eid] / e_hour_n[eid])
            hour_z = (ts.hour - e_hour_mean[eid]) / (hsd + 1e-6)
        else:
            hour_z = 0.0

        # -- trailing failure counters --
        _prune(e_fails[eid], ts - pd.Timedelta(minutes=10))
        entity_fail_10min = len(e_fails[eid])
        _prune(ip_fails[ip], ts - pd.Timedelta(minutes=5))
        ip_fail_5min = len(ip_fails[ip])

        # -- IP fan-out: distinct accounts touched from one IP --
        # Two windows: 10 min catches a fast spray, 60 min catches a campaign
        # paced to stay under a short-window threshold.
        _prune(ip_entities[ip], ts - pd.Timedelta(minutes=60))
        ip_distinct_60 = len({e for _, e in ip_entities[ip]} | {eid})
        cut10 = ts - pd.Timedelta(minutes=10)
        ip_distinct_10 = len({e for t, e in ip_entities[ip] if t >= cut10} | {eid})

        # -- resource breadth in the trailing hour --
        _prune(e_touches[eid], ts - pd.Timedelta(hours=1))
        breadth_1h = len({r for _, r, _ in e_touches[eid]} | {resource})
        # Of that breadth, how many were first-ever contacts for this entity.
        # Novelty must be recorded AT TOUCH TIME: by the time a resource is in
        # the window it has already been added to the entity's known set, so
        # comparing the window against that set can only ever return the
        # current event (this was a real bug -- the feature was capped at 1).
        window_novel = {r for _, r, was_novel in e_touches[eid] if was_novel}
        if new_resource:
            window_novel.add(resource)
        novel_breadth_1h = len(window_novel)

        privileged = int(bool(set(cmds) & PRIVILEGED_COMMANDS))

        out.append(dict(
            session_id=row.session_id,
            entity_id=eid,
            entity_type=row.entity_type,
            timestamp=ts,
            # --- temporal ---
            hour_of_day=ts.hour,
            day_of_week=ts.dayofweek,
            is_off_hours=int(ts.hour < 5 or ts.hour >= 23),
            hour_z=float(np.clip(hour_z, -10, 10)),
            time_since_last_event_min=0.0 if np.isnan(mins_since_last) else float(mins_since_last),
            # --- history depth / cold start ---
            entity_seen_count=seen,
            is_cold_start=int(seen < COLD_START_EVENTS),
            # --- novelty ---
            new_resource_flag=int(new_resource),
            new_ip_for_entity=int(new_ip_for_entity),
            geo_is_new=int(geo_is_new),
            entity_distinct_cities=distinct_cities,
            fp_is_new=int(fp_is_new),
            fp_is_non_modal=int(fp_is_non_modal),
            entity_distinct_fps=distinct_fps,
            auth_method_is_new=int(auth_is_new),
            # --- geo ---
            geo_km_from_home=0.0 if np.isnan(km_from_home) else float(km_from_home),
            geo_velocity_kmph=0.0 if np.isnan(geo_velocity) else float(min(geo_velocity, GEO_VELOCITY_CAP)),
            # --- auth ---
            auth_result_fail=int(auth_result == "fail"),
            entity_fail_count_10min=entity_fail_10min,
            ip_fail_count_5min=ip_fail_5min,
            ip_distinct_entities_10min=ip_distinct_10,
            ip_distinct_entities_60min=ip_distinct_60,
            ip_seen_count=ip_count[ip],
            # --- session shape ---
            session_duration=duration,
            session_duration_z=float(np.clip(duration_z, -10, 10)),
            resources_touched_session=int(row.resources_touched_session),
            resource_breadth_1h=breadth_1h,
            novel_resource_breadth_1h=novel_breadth_1h,
            privileged_cmd_flag=privileged,
            cmd_seq_len=len(cmds),
            cmd_distinct_len=len(set(cmds)),
            # --- passthrough for the analyst UI (not model inputs) ---
            source_ip=ip,
            geo_location=city,
            resource_accessed=resource,
            device_fingerprint=fp,
            auth_method=auth_method,
            auth_result=auth_result,
            command_sequence=row.command_sequence,
        ))

        # ================= UPDATE STATE (strictly after emit) ==============
        e_count[eid] += 1
        e_resources[eid].add(resource)
        e_cities[eid][city] += 1
        e_fps[eid][fp] += 1
        e_auths[eid][auth_method] += 1
        e_ips[eid].add(ip)
        e_last_ts[eid], e_last_city[eid] = ts, city

        n = e_dur_n[eid] + 1                       # Welford: O(1) memory
        delta = duration - e_dur_mean[eid]
        e_dur_n[eid] = n
        e_dur_mean[eid] += delta / n
        e_dur_m2[eid] += delta * (duration - e_dur_mean[eid])

        hn = e_hour_n[eid] + 1
        hdelta = ts.hour - e_hour_mean[eid]
        e_hour_n[eid] = hn
        e_hour_mean[eid] += hdelta / hn
        e_hour_m2[eid] += hdelta * (ts.hour - e_hour_mean[eid])

        e_touches[eid].append((ts, resource, new_resource))
        ip_entities[ip].append((ts, eid))
        ip_count[ip] += 1
        if auth_result == "fail":
            e_fails[eid].append((ts, 1))
            ip_fails[ip].append((ts, 1))

    return pd.DataFrame(out)


# The columns the models are allowed to consume. Identifiers, raw strings and
# anything the analyst UI needs are deliberately excluded.
MODEL_FEATURES = [
    "hour_of_day", "day_of_week", "is_off_hours", "hour_z",
    "time_since_last_event_min", "entity_seen_count", "is_cold_start",
    "new_resource_flag", "new_ip_for_entity", "geo_is_new",
    "entity_distinct_cities", "fp_is_new", "fp_is_non_modal",
    "entity_distinct_fps", "auth_method_is_new", "geo_km_from_home",
    "geo_velocity_kmph", "auth_result_fail", "entity_fail_count_10min",
    "ip_fail_count_5min", "ip_distinct_entities_10min",
    "ip_distinct_entities_60min", "ip_seen_count",
    "session_duration", "session_duration_z", "resources_touched_session",
    "resource_breadth_1h", "novel_resource_breadth_1h", "privileged_cmd_flag",
    "cmd_seq_len", "cmd_distinct_len",
]


# ---------------------------------------------------------------------------
# Causality proof
# ---------------------------------------------------------------------------
def prove_causality(raw: pd.DataFrame, full: pd.DataFrame, prefix_rows: int = 8000) -> bool:
    """Mechanical non-leakage check.

    Recompute features seeing ONLY the first `prefix_rows` events. If any
    feature consulted the future, its value for those rows would differ from
    the full-log run. Requires bit-identical agreement on every model feature.
    """
    ordered = raw.copy()
    ordered["timestamp"] = pd.to_datetime(ordered["timestamp"])
    ordered = ordered.sort_values("timestamp", kind="mergesort").reset_index(drop=True)

    truncated = engineer_features(ordered.head(prefix_rows))
    reference = full.head(prefix_rows)

    assert list(truncated["session_id"]) == list(reference["session_id"]), "row order diverged"

    mismatches = []
    for col in MODEL_FEATURES:
        a = truncated[col].to_numpy(dtype=float)
        b = reference[col].to_numpy(dtype=float)
        if not np.allclose(a, b, rtol=0, atol=0, equal_nan=True):
            n_bad = int((a != b).sum())
            mismatches.append(f"{col} ({n_bad} rows differ)")

    print(f"\n=== CAUSALITY PROOF: recompute on first {prefix_rows} events only ===")
    print(f"Compared {len(MODEL_FEATURES)} model features x {prefix_rows} rows "
          f"= {len(MODEL_FEATURES) * prefix_rows:,} values")
    if mismatches:
        print("LEAKAGE DETECTED in: " + ", ".join(mismatches))
        return False
    print("PASS - every value identical when the future is removed. "
          "No feature depends on data after its own timestamp.")
    return True


def show_first_events(feats: pd.DataFrame, n: int = 5) -> None:
    """Walk one entity's first N events in order and read the running state
    columns, so the causal build-up is visible rather than merely asserted."""
    counts = feats.groupby("entity_id").size()
    eid = counts[(counts >= 12)].index[0]
    sub = feats[feats["entity_id"] == eid].head(n)

    cols = ["timestamp", "entity_seen_count", "is_cold_start", "resource_accessed",
            "new_resource_flag", "geo_location", "geo_is_new", "geo_km_from_home",
            "geo_velocity_kmph", "device_fingerprint", "fp_is_new",
            "entity_distinct_fps", "session_duration", "session_duration_z",
            "resource_breadth_1h"]

    print(f"\n=== First {n} events for entity {eid}, in order ===")
    view = sub[cols].copy()
    view["device_fingerprint"] = view["device_fingerprint"].str.slice(0, 18)
    view["timestamp"] = view["timestamp"].dt.strftime("%m-%d %H:%M:%S")
    print(view.to_string(index=False))
    print(
        "\nRead down the columns:\n"
        "  * entity_seen_count starts at 0 and increments by exactly 1 -- event k\n"
        "    sees k prior observations, never the entity's full history.\n"
        "  * is_cold_start is 1 while seen_count < 5, then falls to 0 on its own.\n"
        "  * new_resource_flag is 1 the FIRST time a resource appears. A leaky\n"
        "    implementation would already 'know' the resource from later rows and\n"
        "    emit 0.\n"
        "  * geo_is_new / fp_is_new are 0 on event 0 -- with no history there is no\n"
        "    baseline to deviate from, so novelty is undefined, not True.\n"
        "  * session_duration_z is exactly 0.0 until 3 durations have been observed;\n"
        "    a full-column mean would have produced a real z-score on event 0.\n"
        "  * geo_velocity_kmph is 0.0 on event 0 (no previous location to travel from)."
    )


def main() -> None:
    raw = pd.read_csv(DATA / "access_logs_labeled.csv")
    labels = raw[["session_id", "label"]]

    feats = engineer_features(raw.drop(columns=["label"]))
    feats = feats.merge(labels, on="session_id", how="left")

    print("=== Feature matrix ===")
    print("shape:", feats.shape)
    print(f"model features: {len(MODEL_FEATURES)}")

    print("\n=== One full example row (a labelled attack, transposed) ===")
    example = feats[feats["label"] == "lateral_movement"].iloc[3]
    print(example.to_string())

    show_first_events(feats)

    ok = prove_causality(raw.drop(columns=["label"]), feats)
    if not ok:
        raise SystemExit("Causality proof failed - refusing to write leaky features.")

    feats.to_csv(DATA / "features.csv", index=False)
    print(f"\nWrote {DATA / 'features.csv'}  ({feats.shape[0]} rows x {feats.shape[1]} cols)")


if __name__ == "__main__":
    main()
