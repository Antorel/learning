"""Подготовка данных для локального интерфейса."""

from collections import Counter
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from authcorrelator.engine import CorrelationEngine
from authcorrelator.experiments import COOLDOWN, Dataset, configure, insufficient_history
from authcorrelator.metrics import TARGETS, Episode, evaluate
from authcorrelator.parsers import import_events, parse_timestamp
from authcorrelator.replay import replay
from authcorrelator.sigma import Rules
from authcorrelator.synthetic import generate_dataset


def synthesize(split, seed, volume):
    generated = generate_dataset(split=split, seed=seed, background_events=volume)
    episodes = [
        Episode(row["attack_id"], row["scenario"], parse_timestamp(row["start"]),
                parse_timestamp(row["end"]), tuple(row["event_ids"]))
        for row in generated.episodes
    ]
    meta = generated.metadata
    return Dataset(split, seed, meta["duration_seconds"] / 3600, "", generated.events, episodes)


def import_uploads(windows, linux):
    with TemporaryDirectory() as temporary:
        paths = {"windows": [], "linux": []}
        for platform, uploads in (("windows", windows), ("linux", linux)):
            for index, upload in enumerate(uploads):
                path = Path(temporary) / f"{platform}-{index}.jsonl"
                path.write_bytes(upload.getvalue())
                paths[platform].append(path)
        events, report = import_events(**paths)
    hours = (events[-1].timestamp - events[0].timestamp).total_seconds() / 3600 if events else 0
    return Dataset("real", None, hours, "", events, None), asdict(report)


def analyze(dataset, rules, overrides, *, speed=0, progress=None, on_alert=None):
    detections, correlations = rules.detections.copy(), rules.correlations.copy()
    for root, config in overrides.items():
        configured = configure(Rules(detections, correlations, rules.roots), root, config)
        detections, correlations = configured.detections, configured.correlations
    configured = Rules(detections, correlations, rules.roots)
    raw = Counter(alert.rule_id for alert in replay(
        dataset.events, CorrelationEngine(configured, cooldown=timedelta()),
    ))

    def track_progress():
        step = max(1, len(dataset.events) // 100)
        for index, event in enumerate(dataset.events, 1):
            yield event
            if progress and (index % step == 0 or index == len(dataset.events)):
                progress(index / len(dataset.events))

    grouped = {root: [] for root in rules.roots}
    alerts = []
    for alert in replay(track_progress(), CorrelationEngine(configured, cooldown=timedelta(seconds=COOLDOWN)),
                        speed=speed):
        alerts.append(alert)
        grouped[alert.rule_id].append(alert)
        if on_alert:
            on_alert(alert)
    rows = []
    for root in rules.roots:
        detection = detections.get(root)
        rule = (detection or correlations[root]).rule
        cold = None
        if detection and detection.profile and dataset.episodes is not None:
            cold = insufficient_history(dataset.events, dataset.episodes, detection.profile)
        rows.append(dict(rule_name=rule.name, title=rule.title, **evaluate(
            grouped[root], dataset.episodes, TARGETS.get(rule.name, ()),
            hours=dataset.hours, raw_count=raw[root], cold_ids=cold,
        )))
    return alerts, rows
