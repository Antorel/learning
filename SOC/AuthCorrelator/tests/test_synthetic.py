import json
import subprocess
import sys
import unittest
from collections import Counter
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from authcorrelator.generate import write_dataset
from authcorrelator.models import AuthEvent
from authcorrelator.synthetic import generate_dataset


class SyntheticDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dataset = generate_dataset(seed=101, background_events=200)
        cls.events = {event.event_id: event for event in cls.dataset.events}
        cls.labels = {label.event_id: label for label in cls.dataset.labels}

    def test_seed_reproduces_all_four_files(self):
        same = generate_dataset(seed=101, background_events=200)
        with TemporaryDirectory() as directory:
            first, second = Path(directory) / "first", Path(directory) / "second"
            write_dataset(self.dataset, first)
            write_dataset(same, second)
            files = {"events.jsonl", "labels.jsonl", "episodes.json", "metadata.json"}
            self.assertEqual({path.name for path in first.iterdir()}, files)
            for name in files:
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
            disk_events = [
                json.loads(line)
                for line in (first / "events.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            disk_labels = [
                json.loads(line)
                for line in (first / "labels.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(disk_events, [event.to_dict() for event in self.dataset.events])
            self.assertEqual(disk_labels, [label.to_dict() for label in self.dataset.labels])
            self.assertEqual(json.loads((first / "episodes.json").read_bytes()), self.dataset.episodes)
            self.assertEqual(json.loads((first / "metadata.json").read_bytes()), self.dataset.metadata)
            with self.assertRaises(FileExistsError):
                write_dataset(same, first)
            self.assertEqual((first / "events.jsonl").read_bytes(), (second / "events.jsonl").read_bytes())
            self.assertEqual(set(Path(directory).iterdir()), {first, second})

    def test_default_splits_and_custom_demo_duration(self):
        tuning = generate_dataset()
        test = generate_dataset(split="test")
        demo = generate_dataset(split="demo")
        self.assertEqual(tuning.metadata["duration_seconds"], 24 * 3600)
        self.assertEqual(test.metadata["duration_seconds"], 24 * 3600)
        self.assertNotEqual(tuning.metadata["seed"], test.metadata["seed"])
        for other in (test, generate_dataset(seed=99)):
            self.assertTrue({e.event_id for e in tuning.events}.isdisjoint(e.event_id for e in other.events))
        self.assertEqual(demo.metadata["duration_seconds"], 2 * 3600)
        custom = generate_dataset(split="demo", hours=1.5, background_events=41)
        self.assertEqual(custom.metadata["duration_seconds"], 5400)
        self.assertEqual(custom.metadata["background_event_count"], 41)
        self.assertEqual(len(custom.episodes), 21)
        for parameters in ({"hours": 23.9}, {"split": "demo", "hours": .9}, {"hours": float("inf")},
                           {"background_events": 40}):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                generate_dataset(**parameters)

    def test_unique_ids_and_deterministic_utc_order(self):
        events = self.dataset.events
        self.assertEqual(len(self.events), len(events))
        self.assertEqual(len(self.labels), len(self.dataset.labels))
        self.assertTrue(all(str(UUID(event.event_id)) == event.event_id for event in events))
        keys = [(event.timestamp, event.event_id) for event in events]
        self.assertEqual(keys, sorted(keys))
        self.assertTrue(all(event.timestamp.tzinfo is UTC for event in events))
        benign = [event for event in events if not self.labels[event.event_id].is_attack]
        self.assertEqual(len(benign), 200)
        self.assertEqual(benign[-1].timestamp - benign[0].timestamp, timedelta(hours=24))

    def test_labels_match_episode_windows_and_all_scenarios(self):
        techniques = {
            "S01": ["T1110.001"], "S02": ["T1110.003"], "S03": ["T1110.004"],
            "S04": ["T1110.001", "T1078"], "S05": ["T1078"],
            "S06": ["T1110.001"], "S07": ["T1110.001"],
        }
        episodes = self.dataset.episodes
        self.assertEqual(Counter(episode["scenario"] for episode in episodes),
                         {scenario: 3 for scenario in techniques})
        self.assertEqual(len({episode["attack_id"] for episode in episodes}), len(episodes))
        self.assertEqual(list(self.events), list(self.labels))
        members = []
        for episode in episodes:
            ids = episode["event_ids"]
            members.extend(ids)
            times = [self.events[event_id].timestamp for event_id in ids]
            self.assertEqual(times, sorted(times))
            self.assertEqual(datetime.fromisoformat(episode["start"]), times[0])
            self.assertEqual(datetime.fromisoformat(episode["end"]), times[-1])
            self.assertEqual(episode["mitre_ids"], techniques[episode["scenario"]])
            for event_id in ids:
                label = self.labels[event_id]
                self.assertEqual(label.attack_id, episode["attack_id"])
                self.assertEqual(label.scenario, episode["scenario"])
                self.assertEqual(list(label.mitre_ids), episode["mitre_ids"])
        self.assertEqual(len(members), len(set(members)))
        self.assertEqual(set(members), {label.event_id for label in self.labels.values() if label.is_attack})
        for label in self.labels.values():
            if not label.is_attack:
                self.assertEqual((label.attack_id, label.scenario, label.mitre_ids), (None, None, ()))
        self.assertTrue(self.dataset.metadata["is_synthetic"])
        self.assertEqual(self.dataset.metadata["attack_event_count"], len(members))
        self.assertEqual(self.dataset.metadata["episode_count"], 21)

    def test_observable_patterns(self):
        for episode in self.dataset.episodes:
            scenario = episode["scenario"]
            with self.subTest(scenario=scenario):
                events = [self.events[event_id] for event_id in episode["event_ids"]]
                source_ips = {event.source_ip for event in events}
                usernames = {event.username for event in events}
                if scenario in {"S02", "S03"}:
                    self.assertEqual((len(source_ips), len(usernames)), (1, len(events)))
                else:
                    self.assertEqual(len(usernames), 1)
                if scenario == "S04":
                    self.assertEqual([event.outcome for event in events],
                                     ["failure"] * (len(events) - 1) + ["success"])
                if scenario == "S05":
                    event, = events
                    previous = [
                        prior for prior in self.dataset.events
                        if (prior.hostname, prior.username) == (event.hostname, event.username)
                        and prior.timestamp < event.timestamp
                    ]
                    self.assertEqual(event.outcome, "success")
                    self.assertTrue(any(prior.outcome == "success" for prior in previous))
                    self.assertNotIn(event.source_ip, {prior.source_ip for prior in previous})
                if scenario == "S06":
                    self.assertGreaterEqual(events[-1].timestamp - events[0].timestamp, timedelta(minutes=8))
                if scenario == "S07":
                    self.assertEqual(len(source_ips), len(events))

    def test_shared_schema_and_legitimate_errors_and_new_sources(self):
        background = [event for event in self.dataset.events if not self.labels[event.event_id].is_attack]
        history = {}
        new_source_platforms = set()
        for event in background:
            key = (event.hostname, event.username)
            previous = history.setdefault(key, set())
            if event.outcome == "success":
                if previous and event.source_ip not in previous:
                    new_source_platforms.add(event.platform)
                previous.add(event.source_ip)
        self.assertEqual(new_source_platforms, {"linux", "windows"})
        self.assertTrue(any(event.outcome == "failure" for event in background))
        core_keys = {"event_id", "timestamp", "platform", "service", "hostname",
                     "source_ip", "username", "outcome"}
        for event in self.dataset.events:
            data = event.to_dict()
            if event.platform == "windows":
                self.assertEqual(set(data), core_keys | {"original_event_id", "logon_type"})
                self.assertEqual(data["original_event_id"], 4624 if event.outcome == "success" else 4625)
                self.assertEqual(event.service, "windows_security")
            else:
                self.assertEqual(set(data), core_keys)
                self.assertEqual(event.service, "sshd")

    def test_model_normalizes_to_utc_and_rejects_naive_timestamp(self):
        local_time = datetime(2025, 1, 1, 6, tzinfo=timezone(timedelta(hours=6)))
        values = dict(event_id="id", platform="linux", service="sshd", hostname="linux-01",
                      source_ip="192.0.2.1", username="user01", outcome="success")
        event = AuthEvent(timestamp=local_time, **values)
        self.assertEqual(event.to_dict()["timestamp"], "2025-01-01T00:00:00Z")
        self.assertIs(event.timestamp.tzinfo, UTC)
        for invalid_time in (local_time.replace(tzinfo=None), "2025-01-01T00:00:00Z", None):
            with self.subTest(timestamp=invalid_time), self.assertRaisesRegex(ValueError, "timestamp"):
                AuthEvent(timestamp=invalid_time, **values)

    def test_model_omits_missing_source_ip_for_both_platforms(self):
        for platform, service in (("linux", "sshd"), ("windows", "windows_security")):
            values = dict(event_id="id", timestamp=datetime(2025, 1, 1, tzinfo=UTC),
                          platform=platform, service=service, hostname="host",
                          username="user01", outcome="success")
            with self.subTest(platform=platform):
                absent = AuthEvent(**values)
                null = AuthEvent(**values, source_ip=None)
                self.assertIsNone(absent.source_ip)
                self.assertEqual(absent, null)
                self.assertNotIn("source_ip", absent.to_dict())
                ipv6 = AuthEvent(**values, source_ip="2001:db8::1")
                self.assertEqual(ipv6.to_dict()["source_ip"], "2001:db8::1")

    def test_model_reports_allowed_platforms(self):
        for invalid_platform in ("macos", "Windows", None):
            with self.subTest(platform=invalid_platform):
                with self.assertRaisesRegex(ValueError, "platform.*linux.*windows"):
                    AuthEvent(event_id="id", timestamp=datetime(2025, 1, 1, tzinfo=UTC),
                              platform=invalid_platform, service="sshd", hostname="host",
                              username="user01", outcome="success")

    def test_model_reports_allowed_outcomes(self):
        for invalid_outcome in ("unknown", "FAILURE", 0):
            with self.subTest(outcome=invalid_outcome):
                with self.assertRaisesRegex(ValueError, "outcome.*success.*failure"):
                    AuthEvent(event_id="id", timestamp=datetime(2025, 1, 1, tzinfo=UTC),
                              platform="windows", service="windows_security", hostname="host",
                              username="user01", outcome=invalid_outcome)

    def test_cli_writes_small_dataset(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "demo"
            command = [sys.executable, "-X", "utf8", "-m", "authcorrelator.generate"]
            help_result = subprocess.run(command + ["--help"], capture_output=True, check=True)
            self.assertIn(b"--background-events", help_result.stdout)
            result = subprocess.run(
                command + ["--split", "demo", "--hours", "1", "--seed", "10",
                           "--background-events", "41", "--output", str(output)],
                capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            info = json.loads((output / "metadata.json").read_bytes())
            self.assertEqual((info["seed"], info["duration_seconds"], info["split"]), (10, 3600, "demo"))
