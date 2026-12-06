import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from authcorrelator.engine import Alert
from authcorrelator.experiments import (
    Dataset, configure, insufficient_history, parameters, run_experiments, run_trial,
)
from authcorrelator.metrics import Episode, TARGETS, evaluate
from authcorrelator.models import AuthEvent
from authcorrelator.replay import DEFAULT_RULES
from authcorrelator.sigma import load_rules

START = datetime(2025, 1, 1, tzinfo=UTC)


def at(second):
    return START + timedelta(seconds=second)


def alert(second, *ids):
    return Alert(str(second), "r", "rule", at(second), "high", (), ids, {}, "test")


def login(identifier, second, source="192.0.2.1", **changes):
    event = AuthEvent(str(identifier), at(second), "linux", "sshd", "host", "demo", "success",
                      source_ip=source)
    return replace(event, **changes)


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.episodes = [
            Episode("a", "S01", at(0), at(10), ("a1", "a2")),
            Episode("b", "S01", at(20), at(30), ("b1",)),
            Episode("c", "S06", at(40), at(50), ("c1",)),
        ]

    def test_episode_counts_latency_and_repeats(self):
        alerts = [alert(8, "a2"), alert(2, "a1"), alert(29, "b1"), alert(60, "background")]
        row = evaluate(alerts, self.episodes, ("S01", "S06"), hours=2, raw_count=7)
        self.assertEqual((row["tp"], row["fp"], row["fn"]), (2, 1, 1))
        self.assertEqual((row["deduplicated_alerts"], row["suppressed_alerts"], row["repeated_alerts"]),
                         (4, 3, 1))
        self.assertEqual(row["latency_seconds"], {"a": 2, "b": 9})
        self.assertEqual(row["mean_latency_seconds"], 5.5)
        self.assertEqual(row["median_latency_seconds"], 5.5)
        for key in ("precision", "recall", "f1"):
            self.assertAlmostEqual(row[key], 2 / 3)
        self.assertEqual(row["fp_per_hour"], .5)

    def test_boundaries_trigger_and_target_scenario(self):
        alerts = [alert(-1, "a1"), alert(10, "a2"), alert(11, "a2"),
                  alert(25, "b1", "background"), alert(40, "c1")]
        row = evaluate(alerts, self.episodes, ("S01",), hours=1, raw_count=5)
        self.assertEqual((row["tp"], row["fp"], row["fn"]), (1, 4, 1))
        self.assertEqual(row["latency_seconds"], {"a": 10})

    def test_overlapping_rules_and_shared_signal(self):
        for name in ("password_guessing", "repeated_failures_long_window"):
            row = evaluate([alert(0, "a1"), alert(40, "c1")], self.episodes, TARGETS[name],
                           hours=1, raw_count=2)
            self.assertEqual((row["tp"], row["fn"]), (2, 1))
        self.assertEqual(set(TARGETS["multiple_accounts_from_source"]), {"S02", "S03"})
        union = evaluate([alert(0, "a1"), alert(1, "a2")], self.episodes, ("S01", "S06"),
                         hours=1, raw_count=2)
        self.assertEqual((union["tp"], union["repeated_alerts"]), (1, 1))

    def test_unlabelled_or_no_independent_targets(self):
        for truth, targets in ((None, ("S01",)), (self.episodes, TARGETS["windows_remote_failure"])):
            row = evaluate([alert(1, "x")], truth, targets, hours=1, raw_count=1)
            for field in ("tp", "fp", "fn", "precision", "recall", "f1", "fp_per_hour", "latency_seconds"):
                self.assertIsNone(row[field])
            self.assertEqual(row["raw_alerts"], 1)

    def test_zero_denominators_and_no_detections(self):
        empty = evaluate([], [], ("S01",), hours=0, raw_count=0)
        for field in ("precision", "recall", "f1", "fp_per_hour"):
            self.assertIsNone(empty[field])
        misses = evaluate([], self.episodes, ("S01",), hours=1, raw_count=0)
        self.assertIsNone(misses["precision"])
        self.assertIsNone(misses["mean_latency_seconds"])
        self.assertIsNone(misses["median_latency_seconds"])
        self.assertEqual((misses["recall"], misses["f1"], misses["fn"]), (0, 0, 2))


class ExperimentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(DEFAULT_RULES)

    def test_cold_profile_is_reported_without_removing_misses(self):
        profile = next(item.profile for item in self.rules.detections.values() if item.profile)
        events = [login("first", 0), login("cold", 299, "192.0.2.2"), login("ready", 300, "192.0.2.3")]
        episodes = [Episode(name, "S05", at(t), at(t), (name,)) for name, t in (("cold", 299), ("ready", 300))]
        cold = insufficient_history(events, episodes, profile)
        self.assertEqual(cold, {"cold"})
        row = evaluate([alert(300, "cold", "ready")], episodes, ("S05",), hours=1, raw_count=1,
                       cold_ids=cold)
        self.assertEqual((row["insufficient_history"], row["missed_with_insufficient_history"]), (1, 1))
        self.assertEqual(row["recall"], .5)

    def test_independent_runs_do_not_change_yaml_defaults(self):
        root = next(key for key, rule in self.rules.correlations.items() if rule.rule.name == "password_guessing")
        config = parameters(self.rules, root)
        events = [login(i, i, outcome="failure") for i in range(6)]
        episode = Episode("a", "S01", at(0), at(5), tuple(str(i) for i in range(6)))
        dataset = Dataset("tuning", 42, 1, "id", events, [episode])
        changed = dict(config, threshold=4)
        self.assertEqual(configure(self.rules, root, changed).correlations[root].minimum, 4)
        for _ in range(2):
            row = run_trial(dataset, self.rules, root, changed, "tuning")
            self.assertEqual((row["raw_alerts"], row["deduplicated_alerts"], row["tp"]), (3, 1, 1))
            self.assertEqual(row["latency_seconds"], {"a": 3})
        self.assertEqual(parameters(self.rules, root), config)

    def test_rejects_reused_dataset_or_seed(self):
        first = Dataset("tuning", 42, 24, "one", [], [])
        for other in (replace(first, split="test", digest="two"), replace(first, split="test", seed=43)):
            with self.assertRaises(ValueError):
                run_experiments(first, other, self.rules)
