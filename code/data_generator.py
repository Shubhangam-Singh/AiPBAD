"""
Synthetic access-log generator for behavioural anomaly detection (deliverable #1).

=============================================================================
DESIGN PRINCIPLE: normal traffic must be *messy*.
=============================================================================
The failure mode of a naive synthetic UEBA dataset is that "normal" is
generated as a fixed point -- every normal event uses the entity's one home
city, its one device fingerprint, one resource at a time, and never fails an
auth. When that happens, five of the seven attack classes become separable by
a single hardcoded predicate with *zero* false positives, and every reported
metric measures the generator rather than the model.

So normal behaviour here carries the same surface features attacks do:

  * multi-day business TRIPS  -> normal events legitimately occur away from
    home, and the home->trip transition legitimately produces a high implied
    travel velocity (real long-haul flights do trip geo-velocity rules; this
    is a genuine production false-positive source and it belongs in the data)
  * MULTIPLE DEVICES per entity, plus mid-window device REFRESH -> a
    never-before-seen fingerprint is not proof of spoofing
  * legitimate AUTH FAILURES (mistyped password, expired token), sometimes
    2-3 in a row -> a failed auth is not proof of brute force
  * ADMIN entities that legitimately run privileged commands
  * SERVICE ACCOUNTS that legitimately touch many resources in batch windows
    -> broad resource access is not proof of lateral movement
  * per-entity session-duration and login-hour distributions, incl. night shift

The attacks are therefore detectable only by *degree* and *combination*, which
is what the feature/scoring layers are actually supposed to be good at.

=============================================================================
LABELLING DISCIPLINE
=============================================================================
Only the row that carries the anomalous signal is labelled positive. The
clearest case is impossible travel: the departure leg is, on its own, a
perfectly ordinary session, so it stays `normal` and only the arrival leg --
the row whose geo-velocity is impossible -- is labelled. Labelling both would
make ~50% of that class unlearnable for no reason.

=============================================================================
OUTPUTS
=============================================================================
  data/access_logs_labeled.csv   full ground truth (evaluation only)
  data/access_logs_hidden.csv    label column dropped (what inference sees)
  data/entity_registry.csv       declared entity facts, for dashboard context

NOTE: entity_registry.csv is deliberately NOT consumed by the detection
pipeline. Treating a declared "home city" / "usual fingerprint" as an oracle
is what makes a UEBA benchmark trivially solvable; features.py derives every
baseline from observed running history instead.
"""

from __future__ import annotations

import math
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from faker import Faker

from paths import DATA

# ---------------------------------------------------------------------------
# Global configuration -- every stochastic step is seeded
# ---------------------------------------------------------------------------
SEED = 42

N_USERS = 150
N_SERVICE_ACCOUNTS = 20
N_DEVICES = 60
N_COLD_START = 15

SIM_DAYS = 14
SIM_START = datetime(2026, 7, 1, 0, 0, 0)

# Session IDs come from a dedicated seeded stream. uuid.uuid4() would be the
# obvious choice and is WRONG here: it draws from os.urandom and ignores every
# seed set above, so two runs of a "fully seeded" generator produce files that
# differ on every row. That is invisible until someone diffs two runs.
_ID_RNG = random.Random(SEED + 99)


def _session_id() -> str:
    return f"{_ID_RNG.getrandbits(48):012x}"


AUTH_METHODS = ["password", "token", "certificate", "biometric", "sso"]
RESOURCE_POOL = [f"resource_{i:03d}" for i in range(1, 121)]
OS_LIST = [
    "Windows11", "Windows10", "Ubuntu22.04", "macOS14", "iOS17",
    "Android14", "FirmwareA_v2.3", "FirmwareB_v1.9",
]

CITIES = {
    "Chennai": (13.0827, 80.2707),
    "Mumbai": (19.0760, 72.8777),
    "Bengaluru": (12.9716, 77.5946),
    "Delhi": (28.7041, 77.1025),
    "Hyderabad": (17.3850, 78.4867),
    "Pune": (18.5204, 73.8567),
    "Singapore": (1.3521, 103.8198),
    "London": (51.5074, -0.1278),
    "New York": (40.7128, -74.0060),
    "Frankfurt": (50.1109, 8.6821),
    "Moscow": (55.7558, 37.6173),
    "Lagos": (6.5244, 3.3792),
}
CITY_NAMES = list(CITIES)

PRIVILEGED_COMMANDS = [
    "escalate_priv", "create_admin", "disable_logging", "dump_credentials",
    "modify_acl", "read_secrets", "delete_logs",
]

CMD_VOCAB = {
    "user": ["list_files", "read_file", "edit_doc", "download", "search", "share_link"],
    "service_account": ["api_call", "read_db", "write_db", "batch_job", "sync", "publish"],
    "edge_device": ["heartbeat", "telemetry_push", "config_read", "status_report", "ota_check"],
}


def haversine_km(city_a: str, city_b: str) -> float:
    """Great-circle distance in km between two named cities."""
    if city_a not in CITIES or city_b not in CITIES:
        return float("nan")
    lat1, lon1 = CITIES[city_a]
    lat2, lon2 = CITIES[city_b]
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
    return 2 * radius * math.asin(math.sqrt(a))


# ---------------------------------------------------------------------------
# Entity profiles
# ---------------------------------------------------------------------------
def _make_fingerprint(rng: random.Random, fake: Faker, entity_type: str) -> str:
    if entity_type == "service_account":
        return f"svc_host_{fake.mac_address()}"
    return f"{rng.choice(OS_LIST)}_{fake.mac_address()}"


def _pick_alt_cities(rng: random.Random, home: str, n: int) -> list[str]:
    """Prefer regionally-plausible destinations, but allow occasional long-haul."""
    others = [c for c in CITY_NAMES if c != home]
    near = [c for c in others if haversine_km(home, c) < 3000]
    out: list[str] = []
    for _ in range(n):
        pool = near if (near and rng.random() < 0.75) else others
        pool = [c for c in pool if c not in out] or [c for c in others if c not in out]
        if not pool:
            break
        out.append(rng.choice(pool))
    return out


def build_entities(rng: random.Random, fake: Faker) -> list[dict]:
    """Persistent behavioural profile per entity. This is the 'truth' the
    detector never sees -- it must re-learn all of it from observed events."""
    entities: list[dict] = []

    for i in range(N_USERS):
        home = rng.choice(CITY_NAMES)
        night_shift = rng.random() < 0.08
        n_devices = rng.choices([1, 2, 3], weights=[0.55, 0.35, 0.10])[0]
        entities.append(dict(
            entity_id=f"user_{i:04d}",
            entity_type="user",
            home_city=home,
            alt_cities=_pick_alt_cities(rng, home, rng.choices([0, 1, 2], weights=[0.45, 0.40, 0.15])[0]),
            trip_rate=rng.uniform(0.0, 0.10),          # P(a given day starts a trip)
            login_hour_mean=rng.uniform(1.5, 5.5) if night_shift else rng.uniform(8.5, 18.5),
            login_hour_std=rng.uniform(1.2, 2.8),
            resource_vocab=rng.sample(RESOURCE_POOL, rng.randint(4, 12)),
            auth_method=rng.choice(AUTH_METHODS),
            fallback_auth=rng.choice(AUTH_METHODS),
            fingerprints=[_make_fingerprint(rng, fake, "user") for _ in range(n_devices)],
            device_weights=sorted([rng.random() + 0.2 for _ in range(n_devices)], reverse=True),
            refresh_day=rng.randint(4, SIM_DAYS - 2) if rng.random() < 0.12 else None,
            refresh_fp=_make_fingerprint(rng, fake, "user"),
            is_admin=rng.random() < 0.05,              # legitimately runs privileged cmds
            fail_prob=rng.uniform(0.01, 0.05),
            dur_mu=rng.uniform(5.4, 6.6),              # lognormal session duration
            dur_sigma=rng.uniform(0.35, 0.8),
            multi_resource_prob=rng.uniform(0.05, 0.25),
            events_per_day=rng.uniform(2.0, 5.5),
        ))

    for i in range(N_SERVICE_ACCOUNTS):
        home = rng.choice(CITY_NAMES)
        entities.append(dict(
            entity_id=f"svc_{i:04d}",
            entity_type="service_account",
            home_city=home,
            # failover datacentre: a service account may legitimately appear
            # from a second region
            alt_cities=_pick_alt_cities(rng, home, 1) if rng.random() < 0.5 else [],
            trip_rate=rng.uniform(0.0, 0.05),
            login_hour_mean=12.0,
            login_hour_std=24.0,                       # flat across the clock
            resource_vocab=rng.sample(RESOURCE_POOL, rng.randint(3, 10)),
            auth_method=rng.choice(["token", "certificate"]),
            fallback_auth="token",
            fingerprints=[_make_fingerprint(rng, fake, "service_account")
                          for _ in range(rng.choices([1, 2], weights=[0.7, 0.3])[0])],
            device_weights=[1.0, 0.35],
            refresh_day=rng.randint(4, SIM_DAYS - 2) if rng.random() < 0.15 else None,
            refresh_fp=_make_fingerprint(rng, fake, "service_account"),
            is_admin=rng.random() < 0.30,              # svc accounts often are privileged
            fail_prob=rng.uniform(0.005, 0.03),
            dur_mu=rng.uniform(4.0, 5.5),
            dur_sigma=rng.uniform(0.3, 0.7),
            # batch windows legitimately touch a lot of resources at once
            multi_resource_prob=rng.uniform(0.15, 0.40),
            batch_prob=rng.uniform(0.05, 0.15),
            events_per_day=rng.uniform(14.0, 30.0),
        ))

    for i in range(N_DEVICES):
        home = rng.choice(CITY_NAMES)
        mobile = rng.random() < 0.25                   # fleet/mobile devices roam
        entities.append(dict(
            entity_id=f"dev_{i:04d}",
            entity_type="edge_device",
            home_city=home,
            alt_cities=_pick_alt_cities(rng, home, rng.randint(1, 2)) if mobile else [],
            trip_rate=rng.uniform(0.05, 0.20) if mobile else 0.0,
            login_hour_mean=12.0,
            login_hour_std=24.0,
            resource_vocab=rng.sample(RESOURCE_POOL, rng.randint(2, 6)),
            auth_method="certificate",
            fallback_auth="token",
            fingerprints=[_make_fingerprint(rng, fake, "edge_device")
                          for _ in range(rng.choices([1, 2], weights=[0.8, 0.2])[0])],
            device_weights=[1.0, 0.25],
            refresh_day=rng.randint(4, SIM_DAYS - 2) if rng.random() < 0.10 else None,
            refresh_fp=_make_fingerprint(rng, fake, "edge_device"),
            is_admin=False,
            fail_prob=rng.uniform(0.005, 0.04),
            dur_mu=rng.uniform(3.5, 5.0),
            dur_sigma=rng.uniform(0.3, 0.7),
            multi_resource_prob=rng.uniform(0.02, 0.10),
            events_per_day=rng.uniform(18.0, 55.0),
        ))

    return entities


# ---------------------------------------------------------------------------
# Normal behaviour
# ---------------------------------------------------------------------------
def _trip_schedule(profile: dict, rng: random.Random) -> dict[int, str]:
    """Map day-index -> city for multi-day trips. Days absent = at home."""
    schedule: dict[int, str] = {}
    if not profile["alt_cities"]:
        return schedule
    day = 0
    while day < SIM_DAYS:
        if rng.random() < profile["trip_rate"]:
            city = rng.choice(profile["alt_cities"])
            length = rng.randint(2, 4)
            for d in range(day, min(day + length, SIM_DAYS)):
                schedule[d] = city
            day += length + rng.randint(1, 3)
        else:
            day += 1
    return schedule


def _fingerprint_for(profile: dict, day: int, rng: random.Random) -> str:
    refresh = profile["refresh_day"]
    if refresh is not None and day >= refresh:
        # after a hardware refresh the new device dominates but the old one
        # still shows up occasionally
        if rng.random() < 0.85:
            return profile["refresh_fp"]
    fps = profile["fingerprints"]
    weights = profile["device_weights"][:len(fps)]
    return rng.choices(fps, weights=weights)[0]


def _session_hour(profile: dict, day: int, rng: random.Random, on_trip: bool) -> float:
    if profile["entity_type"] == "user":
        hour = rng.gauss(profile["login_hour_mean"], profile["login_hour_std"])
        if on_trip:
            # travelling users start later on the first leg and keep odd hours
            hour += rng.uniform(-2.0, 3.0)
        return float(np.clip(hour, 0.0, 23.98))
    return rng.uniform(0.0, 23.98)


def _command_sequence(profile: dict, rng: random.Random, privileged: bool = False,
                      length: int | None = None) -> str:
    pool = CMD_VOCAB[profile["entity_type"]]
    n = length if length is not None else rng.randint(2, 8)
    seq = ["login"] + [rng.choice(pool) for _ in range(n)]
    if privileged:
        seq.insert(rng.randint(1, len(seq)), rng.choice(PRIVILEGED_COMMANDS))
    if rng.random() < 0.9:
        seq.append("logout")
    return ";".join(seq)


def _n_resources(profile: dict, rng: random.Random) -> int:
    """Distinct resources touched in a single session."""
    if profile["entity_type"] == "service_account" and rng.random() < profile.get("batch_prob", 0.0):
        return rng.randint(6, 14)                       # legitimate batch window
    if rng.random() < profile["multi_resource_prob"]:
        return rng.randint(2, 5)
    return 1


def _duration(profile: dict, rng: random.Random) -> int:
    return int(max(3, rng.lognormvariate(profile["dur_mu"], profile["dur_sigma"])))


def _row(profile: dict, ts: datetime, city: str, resource: str, n_res: int,
         auth_method: str, auth_result: str, duration: int, cmds: str,
         fingerprint: str, ip: str, label: str) -> dict:
    return dict(
        session_id=_session_id(),
        entity_id=profile["entity_id"],
        entity_type=profile["entity_type"],
        timestamp=ts,
        source_ip=ip,
        geo_location=city,
        resource_accessed=resource,
        resources_touched_session=n_res,
        auth_method=auth_method,
        auth_result=auth_result,
        session_duration=duration,
        command_sequence=cmds,
        device_fingerprint=fingerprint,
        label=label,
    )


def generate_normal_events(entities: list[dict], rng: random.Random, fake: Faker,
                           nprng: np.random.Generator) -> list[dict]:
    rows: list[dict] = []

    # Shared corporate egress: real enterprises NAT many entities behind a
    # handful of office / VPN gateway addresses. Without this, every entity has
    # private IPs and "more than one account from an IP" becomes a perfect
    # credential-stuffing tell with zero false positives. Detection then has to
    # separate campaigns from NAT by DEGREE of fan-out plus failure rate, which
    # is the real problem.
    egress_pool = [fake.ipv4_public() for _ in range(4)]

    for profile in entities:
        trips = _trip_schedule(profile, rng)
        # each entity keeps a small stable pool of source IPs (home ISP, office,
        # VPN) rather than a fresh random IP every event
        home_ips = [fake.ipv4_public() for _ in range(rng.randint(1, 3))]
        # most corporate entities sit behind one of the shared gateways a good
        # fraction of the time; edge devices dial out directly more often
        corp_ip = rng.choice(egress_pool)
        corp_share = (0.0 if profile["entity_type"] == "edge_device"
                      else rng.uniform(0.35, 0.75))
        for day in range(SIM_DAYS):
            n_events = int(nprng.poisson(profile["events_per_day"]))
            on_trip = day in trips
            city = trips.get(day, profile["home_city"])
            trip_ips = [fake.ipv4_public()] if on_trip else None
            for _ in range(n_events):
                hour = _session_hour(profile, day, rng, on_trip)
                ts = SIM_START + timedelta(days=day, hours=hour)
                n_res = _n_resources(profile, rng)
                resource = rng.choice(profile["resource_vocab"])
                fingerprint = _fingerprint_for(profile, day, rng)
                auth_method = (profile["auth_method"] if rng.random() > 0.05
                               else profile["fallback_auth"])
                if on_trip:
                    ip = rng.choice(trip_ips)
                elif rng.random() < corp_share:
                    ip = corp_ip
                else:
                    ip = rng.choice(home_ips)
                privileged = profile["is_admin"] and rng.random() < 0.12

                # legitimate auth failure: mistyped password / expired token,
                # occasionally 2-3 in a row before a success
                if rng.random() < profile["fail_prob"]:
                    for k in range(rng.randint(1, 3)):
                        rows.append(_row(
                            profile, ts + timedelta(seconds=k * rng.uniform(5, 40)), city,
                            resource, 1, auth_method, "fail", rng.randint(2, 30),
                            "login", fingerprint, ip, "normal"))
                    ts = ts + timedelta(seconds=rng.uniform(45, 180))

                rows.append(_row(
                    profile, ts, city, resource, n_res, auth_method, "success",
                    _duration(profile, rng),
                    _command_sequence(profile, rng, privileged=privileged),
                    fingerprint, ip, "normal"))
    return rows


# ---------------------------------------------------------------------------
# Attack injection
# ---------------------------------------------------------------------------
def inject_brute_force(entities, rows, rng, fake, n_incidents=7):
    """Sustained failed-auth burst against one account from one attacker IP."""
    for _ in range(n_incidents):
        profile = rng.choice(entities)
        day = rng.randint(0, SIM_DAYS - 1)
        base = SIM_START + timedelta(days=day, hours=rng.uniform(0, 23))
        attacker_ip = fake.ipv4_public()
        attacker_fp = f"{rng.choice(OS_LIST)}_{fake.mac_address()}"
        city = rng.choice(CITY_NAMES)
        burst = rng.randint(9, 26)
        for k in range(burst):
            rows.append(_row(
                profile, base + timedelta(seconds=k * rng.uniform(1.5, 6.0)), city,
                rng.choice(profile["resource_vocab"]), 1,
                profile["auth_method"], "fail", rng.randint(1, 6),
                "login", attacker_fp, attacker_ip, "brute_force"))


def inject_impossible_travel(entities, rows, rng, fake, n_incidents=42):
    """Two legs. The departure leg is an ordinary session and stays `normal`;
    only the arrival leg carries the impossible geo-velocity and is labelled."""
    for _ in range(n_incidents):
        profile = rng.choice(entities)
        day = rng.randint(0, SIM_DAYS - 1)
        ts1 = SIM_START + timedelta(days=day, hours=rng.uniform(0, 21))
        home = profile["home_city"]
        far = max((c for c in CITY_NAMES if c != home),
                  key=lambda c: haversine_km(home, c) * rng.uniform(0.6, 1.0))
        gap = rng.uniform(8, 75)                        # minutes -- physically impossible
        ts2 = ts1 + timedelta(minutes=gap)
        fp = _fingerprint_for(profile, day, rng)

        rows.append(_row(profile, ts1, home, rng.choice(profile["resource_vocab"]), 1,
                         profile["auth_method"], "success", rng.randint(60, 600),
                         _command_sequence(profile, rng), fp, fake.ipv4_public(), "normal"))
        rows.append(_row(profile, ts2, far, rng.choice(profile["resource_vocab"]),
                         rng.randint(1, 3), profile["auth_method"], "success",
                         rng.randint(60, 600), _command_sequence(profile, rng),
                         fp, fake.ipv4_public(), "impossible_travel"))


def inject_credential_stuffing(entities, rows, rng, fake, n_campaigns=3):
    """A few IPs spraying many distinct accounts in a short window."""
    users = [e for e in entities if e["entity_type"] == "user"]
    for _ in range(n_campaigns):
        day = rng.randint(0, SIM_DAYS - 1)
        base = SIM_START + timedelta(days=day, hours=rng.uniform(0, 23))
        ips = [fake.ipv4_public() for _ in range(rng.randint(2, 4))]
        city = rng.choice(CITY_NAMES)
        targets = rng.sample(users, min(len(users), rng.randint(18, 32)))
        for profile in targets:
            success = rng.random() < 0.06                # a few credentials work
            rows.append(_row(
                profile, base + timedelta(seconds=rng.uniform(0, 900)), city,
                rng.choice(profile["resource_vocab"]), 1,
                profile["auth_method"], "success" if success else "fail",
                rng.randint(1, 8), "login",
                f"{rng.choice(OS_LIST)}_{fake.mac_address()}",
                rng.choice(ips), "credential_stuffing"))


def inject_lateral_movement(entities, rows, rng, fake, n_incidents=10):
    """Compromised entity sweeps resources outside its vocabulary inside ~1h.

    Note each row's `resources_touched_session` is drawn like a normal session:
    the signal is the *breadth across the trailing hour*, not a per-row count.
    """
    for _ in range(n_incidents):
        profile = rng.choice(entities)
        day = rng.randint(0, SIM_DAYS - 1)
        base = SIM_START + timedelta(days=day, hours=rng.uniform(0, 22))
        outside = [r for r in RESOURCE_POOL if r not in profile["resource_vocab"]]
        targets = rng.sample(outside, rng.randint(7, 15))
        ip = fake.ipv4_public()
        fp = _fingerprint_for(profile, day, rng)
        for j, resource in enumerate(targets):
            rows.append(_row(
                profile, base + timedelta(minutes=j * rng.uniform(1.5, 5.0)),
                profile["home_city"], resource, rng.randint(1, 3),
                profile["auth_method"], "success", rng.randint(20, 240),
                _command_sequence(profile, rng, privileged=(j % 4 == 0)),
                fp, ip, "lateral_movement"))


def inject_device_spoofing(entities, rows, rng, fake, n_incidents=34):
    """An entity's identity presented from a never-before-seen device.

    Because normal entities *do* have several fingerprints and *do* get
    refreshed hardware, the fingerprint alone is not sufficient -- the spoof is
    paired with an out-of-pattern location or hour.
    """
    candidates = [e for e in entities if e["entity_type"] in ("edge_device", "service_account")]
    for _ in range(n_incidents):
        profile = rng.choice(candidates)
        day = rng.randint(0, SIM_DAYS - 1)
        ts = SIM_START + timedelta(days=day, hours=rng.uniform(0, 23))
        spoof_fp = f"{rng.choice(OS_LIST)}_{fake.mac_address()}"
        away = rng.choice([c for c in CITY_NAMES if c != profile["home_city"]])
        rows.append(_row(
            profile, ts, away, rng.choice(profile["resource_vocab"]),
            rng.randint(1, 4), rng.choice(AUTH_METHODS), "success",
            rng.randint(10, 150), _command_sequence(profile, rng, privileged=rng.random() < 0.3),
            spoof_fp, fake.ipv4_public(), "device_spoofing"))


def inject_low_and_slow(entities, rows, rng, fake, n_incidents=8):
    """Patient exfiltration: one off-hours touch of a new resource per day,
    spread over many days. Deliberately near-invisible to per-event scoring."""
    for _ in range(n_incidents):
        profile = rng.choice(entities)
        active = rng.randint(6, SIM_DAYS)
        start = rng.randint(0, SIM_DAYS - active)
        outside = [r for r in RESOURCE_POOL if r not in profile["resource_vocab"]]
        targets = rng.sample(outside, rng.randint(3, 6))
        fp = _fingerprint_for(profile, start, rng)
        ip = fake.ipv4_public()
        for d in range(active):
            ts = SIM_START + timedelta(days=start + d, hours=rng.uniform(1.0, 4.5))
            rows.append(_row(
                profile, ts, profile["home_city"], rng.choice(targets), 1,
                profile["auth_method"], "success", rng.randint(120, 500),
                _command_sequence(profile, rng), fp, ip, "low_and_slow_exfil"))


def inject_insider_drift(entities, rows, rng, fake, n_incidents=12):
    """AMBIGUOUS EDGE CASE, not a clean attack: a legitimate entity slowly
    broadens its resource footprint during normal hours, from home, on its own
    device. Included to stress false-positive behaviour. Expected to be caught
    at a very low rate -- that is the correct outcome, not a bug."""
    for _ in range(n_incidents):
        profile = rng.choice(entities)
        outside = [r for r in RESOURCE_POOL if r not in profile["resource_vocab"]]
        new_res = rng.sample(outside, min(4, len(outside)))
        fp = profile["fingerprints"][0]
        ip = fake.ipv4_public()
        for d in range(SIM_DAYS // 2, SIM_DAYS):
            if rng.random() < 0.45:
                hour = _session_hour(profile, d, rng, on_trip=False)
                ts = SIM_START + timedelta(days=d, hours=hour)
                rows.append(_row(
                    profile, ts, profile["home_city"], rng.choice(new_res),
                    rng.randint(1, 3), profile["auth_method"], "success",
                    rng.randint(60, 400), _command_sequence(profile, rng),
                    fp, ip, "insider_drift"))


def build_cold_start_entities(rows, rng, fake, nprng, n=N_COLD_START) -> list[dict]:
    """Entities that first appear in the final 2 days, with 1-5 events of
    history. Nothing about them is anomalous -- they exist to test that the
    detector flags *uncertainty* rather than silently scoring them as normal."""
    created: list[dict] = []
    for i in range(n):
        etype = rng.choice(["user", "service_account", "edge_device"])
        prefix = {"user": "newuser", "service_account": "newsvc", "edge_device": "newdev"}[etype]
        home = rng.choice(CITY_NAMES)
        profile = dict(
            entity_id=f"{prefix}_{i:03d}",
            entity_type=etype,
            home_city=home,
            alt_cities=[],
            trip_rate=0.0,
            login_hour_mean=rng.uniform(9, 18),
            login_hour_std=1.5,
            resource_vocab=rng.sample(RESOURCE_POOL, rng.randint(2, 6)),
            auth_method=rng.choice(AUTH_METHODS),
            fallback_auth="password",
            fingerprints=[_make_fingerprint(rng, fake, etype)],
            device_weights=[1.0],
            refresh_day=None,
            refresh_fp="",
            is_admin=False,
            fail_prob=0.02,
            dur_mu=5.5,
            dur_sigma=0.5,
            multi_resource_prob=0.15,
            events_per_day=rng.uniform(1.5, 4.0),
        )
        created.append(profile)
        ip = fake.ipv4_public()
        for _ in range(rng.randint(1, 5)):
            day = rng.randint(SIM_DAYS - 2, SIM_DAYS - 1)
            hour = _session_hour(profile, day, rng, on_trip=False)
            ts = SIM_START + timedelta(days=day, hours=hour)
            rows.append(_row(
                profile, ts, home, rng.choice(profile["resource_vocab"]),
                _n_resources(profile, rng), profile["auth_method"], "success",
                _duration(profile, rng), _command_sequence(profile, rng),
                profile["fingerprints"][0], ip, "normal"))
    return created


# ---------------------------------------------------------------------------
# Validation -- the generator refuses to emit an unusable dataset
# ---------------------------------------------------------------------------
MIN_ROWS_PER_CLASS = 15
MIN_ANOMALY_RATE, MAX_ANOMALY_RATE = 0.5, 3.0


def validate(df: pd.DataFrame) -> None:
    counts = df["label"].value_counts()
    rate = 100.0 * (df["label"] != "normal").mean()
    problems: list[str] = []

    if not (MIN_ANOMALY_RATE <= rate <= MAX_ANOMALY_RATE):
        problems.append(
            f"overall anomaly rate {rate:.3f}% outside [{MIN_ANOMALY_RATE}, {MAX_ANOMALY_RATE}]%"
        )
    for label, n in counts.items():
        if label != "normal" and n < MIN_ROWS_PER_CLASS:
            problems.append(f"class '{label}' has only {n} rows (< {MIN_ROWS_PER_CLASS}); "
                            f"raise that pattern's injection rate and regenerate")
    if problems:
        raise SystemExit("DATASET VALIDATION FAILED:\n  - " + "\n  - ".join(problems))
    print(f"[validate] OK: anomaly rate {rate:.3f}% in range, "
          f"all {len(counts) - 1} attack classes >= {MIN_ROWS_PER_CLASS} rows")


# ---------------------------------------------------------------------------
def main() -> None:
    rng = random.Random(SEED)
    nprng = np.random.default_rng(SEED)
    fake = Faker()
    Faker.seed(SEED)

    entities = build_entities(rng, fake)
    rows = generate_normal_events(entities, rng, fake, nprng)
    n_normal = len(rows)

    atk = random.Random(SEED + 7)
    inject_brute_force(entities, rows, atk, fake)
    inject_impossible_travel(entities, rows, atk, fake)
    inject_credential_stuffing(entities, rows, atk, fake)
    inject_lateral_movement(entities, rows, atk, fake)
    inject_device_spoofing(entities, rows, atk, fake)
    inject_low_and_slow(entities, rows, atk, fake)
    inject_insider_drift(entities, rows, atk, fake)
    cold = build_cold_start_entities(rows, atk, fake, nprng)

    df = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)

    print(f"Entities: {len(entities)} established + {len(cold)} cold-start "
          f"= {len(entities) + len(cold)}")
    print(f"Normal baseline events: {n_normal}")
    print(f"Total rows: {len(df)}\n")
    print("label value_counts():")
    print(df["label"].value_counts().to_string())
    print(f"\nOverall anomaly rate: {100 * (df['label'] != 'normal').mean():.3f}%\n")

    validate(df)

    df.to_csv(DATA / "access_logs_labeled.csv", index=False)
    df.drop(columns=["label"]).to_csv(DATA / "access_logs_hidden.csv", index=False)

    registry = pd.DataFrame([dict(
        entity_id=p["entity_id"],
        entity_type=p["entity_type"],
        declared_home_city=p["home_city"],
        n_known_devices=len(p["fingerprints"]) + (1 if p["refresh_day"] is not None else 0),
        usual_auth_method=p["auth_method"],
        resource_vocab_size=len(p["resource_vocab"]),
        is_admin=bool(p["is_admin"]),
    ) for p in entities + cold])
    registry.to_csv(DATA / "entity_registry.csv", index=False)

    print(f"\nWrote:\n  {DATA / 'access_logs_labeled.csv'}"
          f"\n  {DATA / 'access_logs_hidden.csv'}"
          f"\n  {DATA / 'entity_registry.csv'}")


if __name__ == "__main__":
    main()
