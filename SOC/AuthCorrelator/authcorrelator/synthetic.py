"""Воспроизводимое моделирование записей журналов аутентификации."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from math import isfinite
from random import Random
from uuid import NAMESPACE_URL, uuid5

from authcorrelator.models import AuthEvent, EventLabel, Outcome, Platform, utc_timestamp

START = datetime(2025, 1, 1, tzinfo=UTC)
DATASET_DEFAULTS = {"tuning": (24, 42), "test": (24, 43), "demo": (2, 44)}
MITRE_IDS = {
    "S01": ("T1110.001",),
    "S02": ("T1110.003",),
    "S03": ("T1110.004",),
    "S04": ("T1110.001", "T1078"),
    "S05": ("T1078",),
    "S06": ("T1110.001",),
    "S07": ("T1110.001",),
}
REPEATS = 3
SOURCES = tuple(
    f"{network}.{address}"
    for network in ("192.0.2", "198.51.100", "203.0.113")
    for address in range(1, 255)
)


@dataclass(frozen=True, slots=True)
class Target:
    platform: Platform
    hostname: str
    username: str
    usual_ip: str
    alternate_ips: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Observation:
    offset: int
    target: Target
    source_ip: str
    outcome: Outcome


@dataclass(frozen=True, slots=True)
class Dataset:
    events: list[AuthEvent]
    labels: list[EventLabel]
    episodes: list[dict]
    metadata: dict


def _make_hosts(random: Random, client_pool: list[str]) -> list[tuple[Target, ...]]:
    return [
        tuple(
            Target(
                platform, hostname, f"user{number:02d}", random.choice(client_pool),
                tuple(random.sample(client_pool, 8)),
            )
            for number in range(1, 9)
        )
        for platform, hostname in (
            ("linux", "linux-01"), ("linux", "linux-02"),
            ("windows", "windows-01"), ("windows", "windows-02"),
        )
    ]


def _background(
    random: Random, targets: list[Target], duration: int, count: int,
) -> list[Observation]:
    observations = [Observation(0, target, target.usual_ip, "success") for target in targets]
    for platform in ("linux", "windows"):
        target = next(target for target in targets if target.platform == platform)
        observations.extend(
            Observation(offset, target, target.usual_ip, outcome)
            for offset, outcome in ((120, "failure"), (138, "failure"), (153, "success"))
        )
        roaming_ip = random.choice([ip for ip in target.alternate_ips if ip != target.usual_ip])
        observations.append(Observation(240, target, roaming_ip, "success"))
    target = random.choice(targets)
    observations.append(Observation(duration, target, target.usual_ip, "success"))

    while len(observations) < count:
        offset = random.randint(300, duration - 60)
        target = random.choice(targets)
        source = random.choice(target.alternate_ips) if random.random() < .12 else target.usual_ip
        failures = random.randint(1, 3) if random.random() < .12 else 0
        attempts: list[Outcome] = ["failure"] * failures
        if not failures or random.random() < .8:
            attempts.append("success")
        remaining = count - len(observations)
        observations.extend(
            Observation(offset + index * 13, target, source, outcome)
            for index, outcome in enumerate(attempts[:remaining])
        )
    return observations


def _episode(
    random: Random, scenario: str, host: tuple[Target, ...], start: int, client_pool: list[str],
) -> list[Observation]:
    target = random.choice(host)
    source = random.choice(client_pool)
    count = random.randint(5, 8)

    if scenario in ("S02", "S03"):
        # По доступным полям эти сценарии имеют одно распределение наблюдений.
        interval = random.randint(3, 5)
        return [
            Observation(start + index * interval, account, source,
                        "success" if random.random() < .08 else "failure")
            for index, account in enumerate(random.sample(host, count))
        ]
    if scenario == "S06":
        return [
            Observation(start + index * 120, target, source, "failure")
            for index in range(count)
        ]
    if scenario == "S07":
        return [
            Observation(start + index * 5, target, address, "failure")
            for index, address in enumerate(random.sample(client_pool, count))
        ]

    observations = [
        Observation(start + index * 4, target, source, "failure")
        for index in range(count)
    ]
    if scenario == "S04":
        observations.append(Observation(start + count * 4, target, source, "success"))
    return observations


def _episodes(
    random: Random, hosts: list[tuple[Target, ...]], background: list[Observation], duration: int,
    client_pool: list[str],
) -> list[tuple[str, list[Observation]]]:
    plan = [(scenario, repeat) for scenario in MITRE_IDS for repeat in range(REPEATS)]
    random.shuffle(plan)
    # Первый эпизод следует за базовыми входами, последние помещаются в окно датасета.
    available = duration - 300 - 840
    slot_width = available // len(plan)
    episodes: list[tuple[str, list[Observation]]] = []
    new_sources = []
    used_sources: defaultdict[Target, set[str]] = defaultdict(set)
    for record in background:
        used_sources[record.target].add(record.source_ip)
    for index, (scenario, repeat) in enumerate(plan):
        candidates = hosts[:2] if repeat % 2 == 0 else hosts[2:]
        host = random.choice(candidates)
        start = 300 + index * slot_width + random.randrange(slot_width)
        if scenario == "S05":
            new_sources.append((random.choice(host), start))
            continue
        observations = _episode(random, scenario, host, start, client_pool)
        episodes.append((scenario, observations))
        for record in observations:
            used_sources[record.target].add(record.source_ip)

    for target, start in new_sources:
        source = random.choice([ip for ip in client_pool if ip not in used_sources[target]])
        used_sources[target].add(source)
        episodes.append(("S05", [Observation(start, target, source, "success")]))
    return sorted(episodes, key=lambda episode: min(record.offset for record in episode[1]))


def generate_dataset(
    *, split: str = "tuning", hours: float | None = None, seed: int | None = None,
    background_events: int = 2400,
) -> Dataset:
    """Сгенерировать один набор. Границы времени включены с обеих сторон."""
    if split not in DATASET_DEFAULTS:
        raise ValueError("Назначение набора должно быть tuning, test или demo.")
    default_hours, default_seed = DATASET_DEFAULTS[split]
    hours = default_hours if hours is None else hours
    seed = default_seed if seed is None else seed
    min_hours = 1 if split == "demo" else 24
    if not isfinite(hours) or hours < min_hours:
        raise ValueError(f"Для набора {split} укажите не менее {min_hours} ч.")
    if hours > (datetime.max.replace(tzinfo=UTC) - START).days * 24:
        raise ValueError("Продолжительность выходит за допустимый диапазон дат.")
    if background_events < 41:
        raise ValueError("Требуется не менее 41 фонового события.")
    duration = round(hours * 3600)
    random = Random(f"{split}:{seed}")
    dataset_key = f"authcorrelator/synthetic/v1/{split}/{seed}/{duration}/{background_events}"
    namespace = uuid5(NAMESPACE_URL, dataset_key)
    client_pool = random.sample(SOURCES, 64)
    hosts = _make_hosts(random, client_pool)
    targets = [target for host in hosts for target in host]
    background = _background(random, targets, duration, background_events)
    episode_drafts = _episodes(random, hosts, background, duration, client_pool)

    rows = [(observation, None) for observation in background]
    for index, (_, observations) in enumerate(episode_drafts):
        rows.extend((observation, index) for observation in observations)
    rows.sort(key=lambda row: row[0].offset)
    indexed = [
        (record, episode_index, str(uuid5(namespace, f"event/{index}")))
        for index, (record, episode_index) in enumerate(rows)
    ]
    indexed.sort(key=lambda row: (row[0].offset, row[2]))

    episode_ids = [str(uuid5(namespace, f"episode/{index}")) for index in range(len(episode_drafts))]
    events, labels = [], []
    episode_events: list[list[AuthEvent]] = [[] for _ in episode_drafts]
    for record, episode_index, event_id in indexed:
        target = record.target
        windows = target.platform == "windows"
        windows_event_id = 4624 if record.outcome == "success" else 4625
        event = AuthEvent(
            event_id=event_id, timestamp=START + timedelta(seconds=record.offset),
            platform=target.platform, service="windows_security" if windows else "sshd",
            hostname=target.hostname, source_ip=record.source_ip, username=target.username,
            outcome=record.outcome, original_event_id=windows_event_id if windows else None,
            logon_type=3 if windows else None,
        )
        events.append(event)
        if episode_index is None:
            labels.append(EventLabel(event_id, False))
        else:
            scenario = episode_drafts[episode_index][0]
            labels.append(EventLabel(event_id, True, scenario, episode_ids[episode_index], MITRE_IDS[scenario]))
            episode_events[episode_index].append(event)

    episodes = [
        {
            "attack_id": attack_id, "scenario": scenario, "mitre_ids": list(MITRE_IDS[scenario]),
            "start": utc_timestamp(related[0].timestamp), "end": utc_timestamp(related[-1].timestamp),
            "event_ids": [event.event_id for event in related],
        }
        for attack_id, (scenario, _), related in zip(episode_ids, episode_drafts, episode_events, strict=True)
    ]
    metadata = {
        "schema_version": 1, "is_synthetic": True, "split": split, "seed": seed,
        "duration_seconds": duration, "start": utc_timestamp(events[0].timestamp),
        "end": utc_timestamp(events[-1].timestamp), "background_event_count": len(background),
        "event_count": len(events), "attack_event_count": len(events) - len(background),
        "episode_count": len(episodes),
    }
    return Dataset(events, labels, episodes, metadata)
