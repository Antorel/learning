import json
import subprocess
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from authcorrelator.engine import CorrelationEngine, OutOfOrderError
from authcorrelator.models import AuthEvent
from authcorrelator.replay import DEFAULT_RULES, replay
from authcorrelator.sigma import RuleError, load_rules

START = datetime(2025, 1, 1, tzinfo=UTC)


def auth(event_id, second, **changes):
    data = dict(
        event_id=str(event_id), timestamp=START + timedelta(seconds=second),
        platform="linux", service="sshd", hostname="lab", source_ip="192.0.2.1",
        username="u", outcome="failure",
    )
    return AuthEvent(**(data | changes))


def matches(engine, events, rule_name):
    return [alert for event in events for alert in engine.process(event) if alert.rule_name == rule_name]


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(DEFAULT_RULES)

    def engine(self, seconds=0):
        return CorrelationEngine(self.rules, cooldown=timedelta(seconds=seconds))

    def test_single_match_uses_logsource_and_fields(self):
        records = [
            auth("linux", 0, original_event_id=4625, logon_type=10),
            auth("win-other", 1, platform="windows", service="windows_security", original_event_id=4625,
                 logon_type=3),
            auth("hit", 2, platform="windows", service="windows_security", original_event_id=4625,
                 logon_type=10, source_ip=None),
        ]
        alert, = matches(self.engine(), records, "windows_remote_failure")
        self.assertEqual(alert.matched_event_ids, ("hit",))
        self.assertEqual(alert.correlation_key["platform"], "windows")
        self.assertNotIn("source_ip", alert.correlation_key)

    def test_event_count_boundary_and_slow_pattern(self):
        cases = [
            ((0, 15, 30, 45, 60), "password_guessing", 1),
            ((0, 15, 30, 45, 60.000001), "password_guessing", 0),
            ((0, 120, 240, 360, 480), "repeated_failures_long_window", 1),
        ]
        for times, rule, expected in cases:
            with self.subTest(times=times, rule=rule):
                alerts = matches(self.engine(), [auth(i, second) for i, second in enumerate(times)], rule)
                self.assertEqual(len(alerts), expected)
                if alerts:
                    self.assertEqual(alerts[-1].matched_event_ids, ("0", "1", "2", "3", "4"))

    def test_group_separates_hostname_platform_and_service(self):
        for field, other in (("hostname", "other"), ("platform", "windows"), ("service", "other")):
            with self.subTest(field=field):
                records = [auth(i, i) for i in range(4)]
                records.append(auth(4, 4, **{field: other}))
                self.assertFalse(matches(self.engine(), records, "password_guessing"))

    def test_value_count_distinct_includes_both_mitre_tags(self):
        names = ["a", "a", "b", "b", "c", "d"]
        records = [auth(i, i, username=name) for i, name in enumerate(names)]
        alert, = matches(self.engine(), records, "multiple_accounts_from_source")
        self.assertEqual(alert.matched_event_ids, ("1", "3", "4", "5"))
        self.assertEqual(alert.mitre_ids, ("T1110.003", "T1110.004"))

    def test_value_count_expiry_drops_a_value_only_after_last_record(self):
        records = [
            auth(0, 0, username="a"), auth(1, 10, username="a"),
            auth(2, 11, username="b"), auth(3, 12, username="c"),
            auth(4, 130, username="d"), auth(5, 130.000001, username="e"),
        ]
        alerts = matches(self.engine(), records, "multiple_accounts_from_source")
        self.assertEqual([item.matched_event_ids for item in alerts],
                         [("1", "2", "3", "4"), ("2", "3", "4", "5")])

    def test_ip_rules_skip_unknown_source_for_group_and_distinct_value(self):
        without_ip = [auth(i, i, source_ip=None) for i in range(10)]
        engine = self.engine()
        self.assertFalse([alert for event in without_ip for alert in engine.process(event)])
        prefix = [auth(i, i, source_ip=f"192.0.2.{i}") for i in range(10, 13)]
        self.assertFalse(matches(engine, prefix, "failures_from_multiple_sources"))
        duplicate_ip = auth(13, 13, source_ip="192.0.2.12")
        self.assertFalse(matches(engine, [duplicate_ip], "failures_from_multiple_sources"))
        alert, = matches(engine, [auth(14, 14, source_ip="192.0.2.14")], "failures_from_multiple_sources")
        self.assertEqual(alert.matched_event_ids, ("10", "11", "13", "14"))

    def test_temporal_does_not_use_a_single_failure_or_reverse_order(self):
        records = [auth("early-success", 0, outcome="success"), auth("f1", 1),
                   auth("success-with-one-failure", 2, outcome="success")]
        records.extend(auth(f"f{i}", i + 1) for i in range(2, 5))
        records.extend([
            auth("wrong-IP", 6, source_ip="192.0.2.2", outcome="success"),
            auth("missing-IP", 7, source_ip=None, outcome="success"),
            auth("wrong-user", 8, username="other", outcome="success"),
            auth("right", 9, outcome="success"),
        ])
        alert, = matches(self.engine(), records, "success_after_failures")
        self.assertEqual(alert.matched_event_ids, ("f1", "f2", "f3", "f4", "right"))

    def test_temporal_checks_inner_and_outer_windows(self):
        for times, expected in (
            ((0, 40, 80, 120, 180), 1),
            ((0, 40, 80, 121, 180), 0),
            ((0, 40, 80, 120, 180.000001), 0),
            ((0, 1, 2, 3, 170, 180), 1),
        ):
            with self.subTest(times=times):
                records = [auth(i, second) for i, second in enumerate(times[:-1])]
                records.append(auth("end", times[-1], outcome="success"))
                self.assertEqual(len(matches(self.engine(), records, "success_after_failures")), expected)

    def test_duplicate_and_cooldown_use_event_time_at_exact_boundary(self):
        engine = self.engine(seconds=60)
        first = auth(0, 0)
        repeated = [first] * 6
        self.assertFalse(matches(engine, repeated, "password_guessing"))
        records = [auth(i, i) for i in range(1, 11)]
        records.extend(auth(f"tail-{i}", i) for i in (20, 30, 40, 50, 63, 64))
        alerts = matches(engine, records, "password_guessing")
        self.assertEqual([alert.timestamp for alert in alerts],
                         [START + timedelta(seconds=i) for i in (4, 64)])
        self.assertEqual(alerts[0].matched_event_ids, ("0", "1", "2", "3", "4"))

    def test_out_of_order_is_reported_without_mutating_state(self):
        engine = self.engine()
        engine.process(auth("first", 10))
        with self.assertRaises(OutOfOrderError):
            engine.process(auth("late", 9))
        self.assertEqual(engine.last_timestamp, START + timedelta(seconds=10))
        self.assertNotIn("late", engine.seen)
        engine.process(auth("same-time", 10))

    def test_profile_warmup_first_login_known_ip_retention_and_scope(self):
        def login(event_id, second, ip, **changes):
            return auth(event_id, second, source_ip=ip, outcome="success", **changes)

        records = [
            login("initial", 0, "192.0.2.1"),
            login("training", 299, "192.0.2.2"),
            login("ready", 300, "192.0.2.3"),
            login("now-known", 301, "192.0.2.3"),
            login("no-ip", 302, None),
            login("other-host", 303, "192.0.2.4", hostname="other"),
            login("other-platform", 304, "192.0.2.4", platform="windows"),
            login("other-service", 305, "192.0.2.4", service="another"),
            login("other-user", 306, "192.0.2.4", username="other"),
            login("history-expired", 9000, "192.0.2.4"),
        ]
        alert, = matches(self.engine(), records, "new_source_success")
        self.assertEqual(alert.matched_event_ids, ("training", "ready"))
        self.assertEqual(alert.correlation_key["source_ip"], "192.0.2.3")

    def test_large_stream_expires_state_for_inactive_groups(self):
        engine = self.engine()
        for index in range(50_000):
            self.assertFalse(engine.process(auth(index, index, hostname=f"host-{index}")))
        self.assertLessEqual(len(engine.seen), 901)
        for window in engine.windows.values():
            self.assertLessEqual(len(window.groups), 901)
        engine.process(auth("tick", 100_000, source_ip=None))
        self.assertEqual(len(engine.seen), 1)
        self.assertTrue(all(not window.groups for window in engine.windows.values()))


class RuleAndReplayTests(unittest.TestCase):
    def test_changed_yaml_threshold_applies_using_id_reference(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for file in DEFAULT_RULES.glob("*.yml"):
                text = file.read_text(encoding="utf-8")
                if file.name == "mr_auth_patterns.yml":
                    text = text.replace("gte: 5", "gt: 1", 1)
                    text = text.replace("rules: [auth_failure]",
                                        "rules: [8dbe808c-941e-43ee-9c21-000000000001]", 1)
                (directory / file.name).write_text(text, encoding="utf-8")
            engine = CorrelationEngine(load_rules(directory))
            alert, = matches(engine, [auth(1, 1), auth(2, 2)], "password_guessing")
            self.assertEqual(alert.matched_event_ids, ("1", "2"))

    def test_rejects_unsupported_yaml_with_context(self):
        test_cases = [
            ("auth_signals.yml", "outcome: 'failure'", "outcome|contains: 'failure'", "outcome"),
            ("auth_signals.yml", "condition: selection", "condition: 'selection or extra'", "condition"),
            ("auth_signals.yml", "outcome: 'failure'", "outcome: 'fail*'", "литералы"),
            ("auth_signals.yml", "outcome: 'failure'", "outcome: 'failure'\n        outcome: 'success'", "уникальными"),
            ("mr_auth_patterns.yml", "type: event_count", "type: temporal", "correlation.type"),
            ("mr_auth_patterns.yml", "rules: [auth_failure]", "rules: [missing]", "неизвестное правило"),
            ("mr_auth_patterns.yml", "hostname, platform, service, username", "username", "group-by"),
            ("mr_auth_patterns.yml", "timespan: 1m", "timespan: yesterday", "timespan"),
            ("mr_auth_patterns.yml", "gte: 5", "lte: 5", "condition"),
            ("mr_auth_patterns.yml", "rules: [failures_before_success, auth_success]",
             "rules: [failures_before_success, auth_success, auth_failure]", "два этапа"),
            ("mr_auth_patterns.yml", "rules: [failures_before_success, auth_success]",
             "rules: [success_after_failures, auth_success]", "цепочка"),
        ]
        for filename, old, new, error in test_cases:
            with self.subTest(old=old, new=new), TemporaryDirectory() as temporary:
                directory = Path(temporary)
                for file in DEFAULT_RULES.glob("*.yml"):
                    text = file.read_text(encoding="utf-8")
                    if file.name == filename:
                        text = text.replace(old, new, 1)
                    (directory / file.name).write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(RuleError, error):
                    load_rules(directory)

    @patch("authcorrelator.replay.time.sleep")
    def test_speed_only_affects_wait_time(self, sleep):
        rules = load_rules(DEFAULT_RULES)
        records = [auth(i, i * 10) for i in range(5)]
        immediate = list(replay(records, CorrelationEngine(rules)))
        self.assertEqual(sleep.call_count, 0)
        accelerated = list(replay(records, CorrelationEngine(rules), speed=5))
        self.assertEqual(accelerated, immediate)
        self.assertEqual([call.args for call in sleep.call_args_list], [(2.0,)] * 4)

    def test_cli_replays_without_labels_and_rejects_labels_as_input(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            events = root / "events.jsonl"
            events.write_text("".join(json.dumps(auth(i, i).to_dict()) + "\n" for i in range(5)),
                              encoding="utf-8")
            labels = root / "labels.jsonl"
            first, second, third = root / "first.jsonl", root / "second.jsonl", root / "third.jsonl"

            def run(source, output, *, check=True):
                return subprocess.run(
                    [sys.executable, "-X", "utf8", "-m", "authcorrelator.replay",
                     "--events", str(source), "--output", str(output)],
                    capture_output=True, check=check,
                )

            run(events, first)
            labels.write_text('{"event_id":"0","is_attack":true}\n', encoding="utf-8")
            run(events, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            alert = json.loads(first.read_bytes().splitlines()[0])
            self.assertEqual(set(alert), {
                "alert_id", "rule_id", "rule_name", "timestamp", "severity", "mitre_ids",
                "matched_event_ids", "correlation_key", "description",
            })
            self.assertEqual(run(labels, third, check=False).returncode, 1)
            self.assertFalse(third.exists())
