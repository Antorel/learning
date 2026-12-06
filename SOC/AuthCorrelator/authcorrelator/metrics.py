"""Оценка эпизодов после завершения корреляции."""

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import mean, median

from authcorrelator.engine import Alert
from authcorrelator.models import AuthEvent
from authcorrelator.parsers import parse_timestamp

TARGETS = {
    "password_guessing": ("S01", "S06"),
    "repeated_failures_long_window": ("S01", "S06"),
    "multiple_accounts_from_source": ("S02", "S03"),
    "success_after_failures": ("S04",),
    "new_source_success": ("S05",),
    "failures_from_multiple_sources": ("S07",),
    "windows_remote_failure": (),
}


@dataclass(frozen=True)
class Episode:
    attack_id: str
    scenario: str
    start: datetime
    end: datetime
    event_ids: tuple[str, ...]


def load_episodes(directory: Path, events: list[AuthEvent]) -> list[Episode] | None:
    labels_path = directory / "labels.jsonl"
    episodes_path = directory / "episodes.json"
    if not labels_path.exists() and not episodes_path.exists():
        return None
    times = {event.event_id: event.timestamp for event in events}
    if len(times) != len(events):
        raise ValueError("Повторный event_id в наборе.")
    labels = {}
    for line in labels_path.read_text(encoding="utf-8-sig").splitlines():
        row = json.loads(line)
        identifier = row["event_id"]
        if identifier in labels or type(row["is_attack"]) is not bool:
            raise ValueError("Некорректная или повторная метка.")
        labels[identifier] = (row["attack_id"], row["scenario"]) if row["is_attack"] else None
    if labels.keys() != times.keys():
        raise ValueError("Неполная разметка событий.")
    episodes = []
    seen = set()
    assigned = {}
    for row in json.loads(episodes_path.read_text(encoding="utf-8-sig")):
        episode = Episode(row["attack_id"], row["scenario"], parse_timestamp(row["start"]),
                          parse_timestamp(row["end"]), tuple(row["event_ids"]))
        if not episode.event_ids or not episode.attack_id or episode.attack_id in seen:
            raise ValueError("Пустой или повторный эпизод.")
        seen.add(episode.attack_id)
        for identifier in episode.event_ids:
            if identifier in assigned or identifier not in times:
                raise ValueError("Неизвестное событие или пересечение разметки эпизодов.")
            if not episode.start <= times[identifier] <= episode.end:
                raise ValueError("Время события выходит за границы эпизода.")
            assigned[identifier] = (episode.attack_id, episode.scenario)
        episodes.append(episode)
    if assigned != {key: value for key, value in labels.items() if value is not None}:
        raise ValueError("Разметка событий расходится с эпизодами.")
    return episodes


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def evaluate(
    alerts: list[Alert], episodes: list[Episode] | None, targets: tuple[str, ...],
    *, hours: float, raw_count: int, cold_ids: set[str] | None = None,
) -> dict:
    """Алерты одного правила после подавления, либо согласованная группа правил."""
    if raw_count < len(alerts) or hours < 0:
        raise ValueError("Проверьте число алертов и длительность.")
    row = dict(raw_alerts=raw_count, suppressed_alerts=raw_count - len(alerts),
               deduplicated_alerts=len(alerts), repeated_alerts=None, tp=None, fp=None, fn=None,
               precision=None, recall=None, f1=None, latency_seconds=None,
               mean_latency_seconds=None, median_latency_seconds=None, fp_per_hour=None,
               insufficient_history=None, missed_with_insufficient_history=None)
    if episodes is None or not targets:
        return row
    eligible = [episode for episode in episodes if episode.scenario in targets]
    by_event = {identifier: episode for episode in eligible for identifier in episode.event_ids}
    latency = {}
    repeats = fp = 0
    for alert in sorted(alerts, key=lambda item: (item.timestamp, item.alert_id)):
        trigger = alert.matched_event_ids[-1] if alert.matched_event_ids else None
        episode = by_event.get(trigger)
        if episode is None or not episode.start <= alert.timestamp <= episode.end:
            fp += 1
        elif episode.attack_id in latency:
            repeats += 1
        else:
            latency[episode.attack_id] = (alert.timestamp - episode.start).total_seconds()
    tp = len(latency)
    fn = len(eligible) - tp
    row.update(repeated_alerts=repeats, tp=tp, fp=fp, fn=fn,
               precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn),
               f1=ratio(2 * tp, 2 * tp + fp + fn), latency_seconds=latency,
               mean_latency_seconds=mean(latency.values()) if latency else None,
               median_latency_seconds=median(latency.values()) if latency else None,
               fp_per_hour=ratio(fp, hours))
    if cold_ids is not None:
        cold = cold_ids.intersection(episode.attack_id for episode in eligible)
        row.update(insufficient_history=len(cold), missed_with_insufficient_history=len(cold - latency.keys()))
    return row
