"""Локальные эксперименты на независимых наборах синтетических журналов."""

import argparse
import csv
import json
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, replace
from datetime import timedelta
from hashlib import sha256
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from authcorrelator.engine import CorrelationEngine
from authcorrelator.history import PROFILE_FIELDS
from authcorrelator.metrics import TARGETS, Episode, evaluate, load_episodes
from authcorrelator.models import AuthEvent
from authcorrelator.replay import DEFAULT_RULES, read_events, replay
from authcorrelator.sigma import Rules, load_rules

COOLDOWN = 60
BASELINE = "password_guessing"
EXTRA = {"S06": "repeated_failures_long_window", "S07": "failures_from_multiple_sources"}


@dataclass
class Dataset:
    split: str
    seed: int
    hours: float
    digest: str
    events: list[AuthEvent]
    episodes: list[Episode] | None


def load_dataset(path: Path, split: str) -> Dataset:
    meta = json.loads((path / "metadata.json").read_text(encoding="utf-8"))
    if meta.get("is_synthetic") is not True or meta["split"] != split:
        raise ValueError(f"Ожидается размеченный синтетический набор {split}.")
    events = list(read_events(path / "events.jsonl"))
    episodes = load_episodes(path, events)
    if not episodes or not events or type(meta["seed"]) is not int:
        raise ValueError("Требуются непустые события, эпизоды и целочисленный seed.")
    duration = (events[-1].timestamp - events[0].timestamp).total_seconds()
    if duration <= 0 or duration != meta["duration_seconds"]:
        raise ValueError("Период событий расходится с метаданными.")
    digest = sha256((path / "events.jsonl").read_bytes()).hexdigest()
    return Dataset(split, meta["seed"], duration / 3600, digest, events, episodes)


def parameters(rules: Rules, root: str) -> dict:
    if root in rules.detections:
        profile = rules.detections[root].profile
        if not profile:
            return {}
        return {"warmup_s": int(profile.warmup.total_seconds()),
                "retention_s": int(profile.retention.total_seconds())}
    rule = rules.correlations[root]
    result = {"window_s": int(rule.window.total_seconds())}
    if rule.kind == "temporal_ordered":
        rule = rules.correlations[rule.references[0]]
        result["inner_window_s"] = int(rule.window.total_seconds())
    result["threshold"] = rule.minimum
    return result


def grid(default: dict):
    if "threshold" in default:
        threshold = default["threshold"]
        for count, scale in product(range(max(1, threshold - 1), threshold + 2), (0.5, 1, 2)):
            config = dict(default, threshold=count, window_s=max(1, int(default["window_s"] * scale)))
            if "inner_window_s" in config:
                config["inner_window_s"] = max(1, int(default["inner_window_s"] * scale))
            yield config
    elif "warmup_s" in default:
        for scale in (0.5, 1, 2):
            warmup = max(1, int(default["warmup_s"] * scale))
            if warmup < default["retention_s"]:
                yield dict(default, warmup_s=warmup)
    else:
        yield default


def configure(rules: Rules, root: str, config: dict) -> Rules:
    detections = rules.detections.copy()
    correlations = rules.correlations.copy()
    if "warmup_s" in config:
        detection = detections[root]
        profile = replace(detection.profile, warmup=timedelta(seconds=config["warmup_s"]),
                          retention=timedelta(seconds=config["retention_s"]))
        detections[root] = replace(detection, profile=profile)
    elif "threshold" in config:
        rule = correlations[root]
        correlations[root] = replace(rule, window=timedelta(seconds=config["window_s"]))
        if rule.kind == "temporal_ordered":
            inner = rule.references[0]
            correlations[inner] = replace(correlations[inner], minimum=config["threshold"],
                                          window=timedelta(seconds=config["inner_window_s"]))
        else:
            correlations[root] = replace(correlations[root], minimum=config["threshold"])
    return Rules(detections, correlations, (root,))


def insufficient_history(events, episodes, settings):
    history = defaultdict(deque)
    eligible = set()
    for event in events:
        if event.outcome != "success" or not event.source_ip:
            continue
        key = tuple(getattr(event, field) for field in PROFILE_FIELDS)
        times = history[key]
        while times and event.timestamp - times[0] > settings.retention:
            times.popleft()
        if times and event.timestamp - times[0] >= settings.warmup:
            eligible.add(event.event_id)
        times.append(event.timestamp)
    return {episode.attack_id for episode in episodes
            if episode.scenario == "S05" and eligible.isdisjoint(episode.event_ids)}


def run_trial(dataset: Dataset, rules: Rules, root: str, config: dict, phase: str,
              scenario: str | None = None) -> dict:
    selected = configure(rules, root, config)
    rule = (selected.detections.get(root) or selected.correlations[root]).rule
    targets = (scenario,) if scenario else TARGETS[rule.name]
    start = perf_counter()
    raw_count = sum(1 for _ in replay(dataset.events, CorrelationEngine(selected, cooldown=timedelta())))
    raw_seconds = perf_counter() - start
    start = perf_counter()
    alerts = list(replay(dataset.events, CorrelationEngine(selected, cooldown=timedelta(seconds=COOLDOWN))))
    elapsed = perf_counter() - start
    cold = None
    if "warmup_s" in config and dataset.episodes is not None:
        cold = insufficient_history(dataset.events, dataset.episodes, selected.detections[root].profile)
    return dict(
        dataset_id=dataset.digest, split=dataset.split, seed=dataset.seed, phase=phase,
        rule_id=root, rule_name=rule.name, scenarios="|".join(targets), parameters=config,
        cooldown_seconds=COOLDOWN, duration_hours=dataset.hours, processing_seconds=elapsed,
        raw_processing_seconds=raw_seconds,
        **evaluate(alerts, dataset.episodes, targets, hours=dataset.hours, raw_count=raw_count, cold_ids=cold),
    )


def _rank(row, default):
    score = row["f1"]
    latency = row["mean_latency_seconds"]
    return (-(score if score is not None else -1), row["fp"] or 0,
            latency if latency is not None else float("inf"), row["parameters"] != default,
            json.dumps(row["parameters"], sort_keys=True))


def compare_evasion(dataset: Dataset, rules: Rules, roots: dict) -> tuple[list, list]:
    comparisons, runs = [], []
    for scenario, additional in EXTRA.items():
        episodes = [item for item in dataset.episodes if item.scenario == scenario]
        if not episodes:
            raise ValueError(f"Для сравнения отсутствуют эпизоды {scenario}.")
        excluded = {identifier for item in dataset.episodes if item.scenario != scenario
                    for identifier in item.event_ids}
        events = [event for event in dataset.events if event.event_id not in excluded]
        digest = sha256(json.dumps([event.to_dict() for event in events], sort_keys=True).encode()).hexdigest()
        subset = replace(dataset, events=events, episodes=episodes, digest=digest)
        pair = []
        for name in (BASELINE, additional):
            root = roots[name]
            row = run_trial(subset, rules, root, parameters(rules, root), "evasion", scenario)
            pair.append(row)
            runs.append(row)
        before, after = pair
        comparison = dict(scenario=scenario, dataset_id=digest, seed=dataset.seed, cooldown_seconds=COOLDOWN,
                          baseline_rule=BASELINE, additional_rule=additional)
        for field in ("tp", "fn", "fp", "precision", "recall", "f1", "mean_latency_seconds",
                      "median_latency_seconds", "fp_per_hour"):
            left, right = before[field], after[field]
            comparison["baseline_" + field] = left
            comparison["additional_" + field] = right
            comparison["delta_" + field] = right - left if left is not None and right is not None else None
        comparisons.append(comparison)
    return comparisons, runs


def run_experiments(tuning: Dataset, test: Dataset, rules: Rules) -> dict:
    if tuning.episodes is None or test.episodes is None:
        raise ValueError("Для экспериментов требуются размеченные синтетические наборы.")
    if (tuning.split, test.split) != ("tuning", "test") or tuning.seed == test.seed or tuning.digest == test.digest:
        raise ValueError("Нужны независимые tuning и test с разными seed и содержимым.")
    roots = {(rules.detections.get(root) or rules.correlations[root]).rule.name: root for root in rules.roots}
    if roots.keys() != TARGETS.keys():
        raise ValueError("Состав активных правил расходится с таблицей целевых сценариев.")
    runs, selected, metrics = [], {}, []
    for name, root in roots.items():
        default = parameters(rules, root)
        candidates = [run_trial(tuning, rules, root, config, "tuning") for config in grid(default)]
        runs.extend(candidates)
        selected[name] = min(candidates, key=lambda row: _rank(row, default))["parameters"]
    for name, root in roots.items():
        metrics.append(run_trial(test, rules, root, selected[name], "final"))
    comparisons, evasion_runs = compare_evasion(test, rules, roots)
    return dict(selected=selected, metrics=metrics, experiments=runs + metrics + evasion_runs,
                evasion_comparison=comparisons, targets=TARGETS)


def _write_csv(path, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, sort_keys=True) if isinstance(value, dict) else value
                             for key, value in row.items()})


def write_charts(stage, results):
    from plotly import graph_objects as go
    from plotly.subplots import make_subplots

    titles = {
        BASELINE: "Серия отказов",
        "multiple_accounts_from_source": "Несколько учётных записей",
        "success_after_failures": "Успех после отказов",
        "repeated_failures_long_window": "Расширенное окно",
        "failures_from_multiple_sources": "Несколько источников",
    }
    series = (("precision", "Precision", "#3068bc"), ("recall", "Recall", "#c56125"),
              ("f1", "F1", "#00816b"))
    for axis, label in (("threshold", "Порог, число совпадений"), ("window_s", "Окно, секунды")):
        figure = make_subplots(rows=3, cols=2, subplot_titles=list(titles.values()), vertical_spacing=0.13)
        for index, name in enumerate(titles):
            selected = results["selected"][name]
            fixed = "threshold" if axis == "window_s" else "window_s"
            rows = sorted((row for row in results["experiments"] if row["phase"] == "tuning"
                           and row["rule_name"] == name and row["parameters"][fixed] == selected[fixed]),
                          key=lambda row: row["parameters"][axis])
            position = dict(row=index // 2 + 1, col=index % 2 + 1)
            for field, title, color in series:
                figure.add_trace(go.Scatter(
                    x=[row["parameters"][axis] for row in rows], y=[row[field] for row in rows],
                    name=title, mode="lines+markers", line_color=color, legendgroup=field,
                    showlegend=index == 0, customdata=[row["fp"] for row in rows],
                    hovertemplate="%{x} · %{y:.3f}<br>Ложных эпизодов %{customdata}",
                ), **position)
            figure.update_xaxes(title_text=label, tickvals=[row["parameters"][axis] for row in rows],
                                **position)
            figure.update_yaxes(range=[-0.05, 1.05], tickformat=".0%", **position)
        figure.update_layout(template="plotly_white", height=960, title=f"Настройка на tuning · {label}",
                             legend_orientation="h", legend_y=1.09)
        figure.write_html(stage / f"{axis}.html", include_plotlyjs=True, auto_open=False)

    figure = make_subplots(rows=1, cols=3, subplot_titles=("Recall", "Ложные эпизоды", "Средняя задержка, с"))
    for i, (prefix, title, color) in enumerate((("baseline", "Базовое", "#3068bc"),
                                                 ("additional", "Дополнительное", "#00816b"))):
        for column, field in enumerate(("recall", "fp", "mean_latency_seconds"), 1):
            rows = results["evasion_comparison"]
            values = [row[f"{prefix}_{field}"] for row in rows]
            figure.add_trace(go.Bar(
                x=[row["scenario"] for row in rows], y=values, name=title, marker_color=color,
                legendgroup=prefix, showlegend=column == 1, offsetgroup=str(i),
                text=[f"{v:.3g}" if v is not None else "" for v in values], textposition="outside",
                cliponaxis=False,
            ), row=1, col=column)
    figure.update_yaxes(range=[0, 1.15], tickformat=".0%", row=1, col=1)
    figure.update_layout(template="plotly_white", barmode="group", height=520,
                         title="Синтетические S06 и S07 · при отсутствии обнаружений задержка недоступна")
    figure.write_html(stage / "evasion.html", include_plotlyjs=True, auto_open=False)


def write_reports(output: Path, results: dict) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError("Для отчётов укажите новый каталог.")
    with TemporaryDirectory(dir=output.parent) as temporary:
        stage = Path(temporary) / "reports"
        stage.mkdir()
        for key in ("metrics", "experiments", "evasion_comparison"):
            _write_csv(stage / f"{key}.csv", results[key])
        (stage / "summary.json").write_text(
            json.dumps(results, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8",
        )
        write_charts(stage, results)
        stage.rename(output)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Подбор параметров и независимая оценка эпизодов.")
    parser.add_argument("--tuning", type=Path, default=Path("data/synthetic/tuning"))
    parser.add_argument("--test", type=Path, default=Path("data/synthetic/test"))
    parser.add_argument("--output", type=Path, default=Path("reports"))
    args = parser.parse_args(argv)
    try:
        tuning = load_dataset(args.tuning, "tuning")
        test = load_dataset(args.test, "test")
        results = run_experiments(tuning, test, load_rules(DEFAULT_RULES))
        results["rules_yaml"] = {file.name: file.read_text(encoding="utf-8")
                                 for file in sorted(DEFAULT_RULES.iterdir()) if file.suffix in (".yml", ".yaml")}
        write_reports(args.output, results)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Ошибка эксперимента: {error}", file=sys.stderr)
        return 1
    print(f"Отчёты сохранены в {args.output}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
