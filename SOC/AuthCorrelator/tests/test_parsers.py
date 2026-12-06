import json
import os
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from authcorrelator.collect_linux import collect
from authcorrelator.parsers import ImportReport, import_events, parse_linux, parse_windows, write_import

FIXTURES = Path(__file__).parent / "fixtures"
WINDOWS = FIXTURES / "windows_security.jsonl"
LINUX = FIXTURES / "sshd_export.jsonl"


class ParserTests(unittest.TestCase):
    def test_import_cleanup_keeps_file_created_by_another_writer(self):
        with TemporaryDirectory() as temporary:
            output = Path(temporary) / "import"
            report_path = output / "import_report.json"
            real_open = Path.open

            def collide(path, *args, **kwargs):
                if path == report_path:
                    with real_open(path, "x", encoding="utf-8") as stream:
                        stream.write("existing user data")
                return real_open(path, *args, **kwargs)

            with patch.object(Path, "open", collide), self.assertRaises(FileExistsError):
                write_import(output, [], ImportReport(), origin="example")
            self.assertFalse((output / "events.jsonl").exists())
            self.assertEqual(report_path.read_text(encoding="utf-8"), "existing user data")

    def test_windows_success_failure_and_logon_type(self):
        rows = WINDOWS.read_text(encoding="utf-8").splitlines()
        success, failure, duplicate = [parse_windows(json.loads(row)) for row in rows[:3]]
        self.assertEqual((success.outcome, success.original_event_id, success.logon_type),
                         ("success", 4624, 2))
        self.assertEqual(success.username, "учебный")
        self.assertEqual(success.timestamp, datetime(2025, 1, 1, 9, microsecond=123456, tzinfo=UTC))
        self.assertNotIn("source_ip", success.to_dict())
        self.assertEqual((failure.outcome, failure.original_event_id, failure.logon_type, failure.source_ip),
                         ("failure", 4625, 10, "192.0.2.7"))
        self.assertNotEqual(success.event_id, failure.event_id)
        self.assertEqual(failure.event_id, duplicate.event_id)
        record = json.loads(rows[0])
        del record["source_ip"], record["logon_type"]
        event = parse_windows(record)
        self.assertIsNone(event.source_ip)
        self.assertIsNone(event.logon_type)

    def test_ssh_result_and_distinct_journal_records(self):
        rows = LINUX.read_text(encoding="utf-8").splitlines()
        success, failure, authlog = [parse_linux(json.loads(row)) for row in rows[:3]]
        self.assertEqual((success.platform, success.service, success.outcome, success.source_ip),
                         ("linux", "sshd", "success", "2001:db8::10"))
        self.assertEqual(success.timestamp.microsecond, 100000)
        self.assertEqual((failure.username, failure.outcome), ("unknown-user", "failure"))
        self.assertEqual(authlog.outcome, "success")
        record = json.loads(rows[0])
        record["cursor"] = "other-cursor"
        self.assertNotEqual(success.event_id, parse_linux(record).event_id)

    def test_report_sorts_and_counts_mutually_exclusive_results(self):
        events, report = import_events(windows=[WINDOWS], linux=[LINUX])
        self.assertEqual(asdict(report), {"imported": 5, "skipped": 2, "duplicates": 1, "invalid": 2})
        self.assertEqual(len(events), len({event.event_id for event in events}))
        self.assertEqual(events, sorted(events, key=lambda event: (event.timestamp, event.event_id)))
        self.assertTrue(all(event.timestamp.tzinfo is UTC for event in events))
        self.assertTrue(all("is_attack" not in event.to_dict() for event in events))

    def test_json_errors_encoding_and_missing_timezone(self):
        record = json.loads(WINDOWS.read_text(encoding="utf-8").splitlines()[0])
        record["timestamp"] = "2025-01-01T12:00:00"
        missing_zone = json.dumps(record).encode("utf-8")
        with TemporaryDirectory() as temporary:
            bad = Path(temporary) / "bad.jsonl"
            bad.write_bytes(b"\xef\xbb\xbf \n\nnot json\n[]\n\xff\n" + missing_zone + b"\n")
            events, report = import_events(windows=[bad], linux=[])
        self.assertFalse(events)
        self.assertEqual(asdict(report), {"imported": 0, "skipped": 0, "duplicates": 0, "invalid": 4})

    def test_import_cli_writes_events_and_report_only(self):
        with TemporaryDirectory() as temporary:
            output = Path(temporary) / "import"
            cmd = [sys.executable, "-X", "utf8", "-m", "authcorrelator.parsers",
                   "--windows", str(WINDOWS), "--linux", str(LINUX), "--origin", "example",
                   "--output", str(output)]
            result = subprocess.run(cmd, capture_output=True, check=True)
            self.assertIn("Импортировано: 5".encode(), result.stdout)
            self.assertEqual({file.name for file in output.iterdir()}, {"events.jsonl", "import_report.json"})
            report = json.loads((output / "import_report.json").read_bytes())
            self.assertEqual(report["duplicates"], 1)
            self.assertEqual(report["origin"], "example")
            existing_events = (output / "events.jsonl").read_bytes()
            self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 1)
            self.assertEqual((output / "events.jsonl").read_bytes(), existing_events)


class LinuxCollectorTests(unittest.TestCase):
    def test_authlog_period_rotation_of_year_and_projection(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "auth.log"
            source.write_bytes((FIXTURES / "sshd_authlog.txt").read_bytes())
            anchor = datetime(2025, 1, 1, 2, tzinfo=UTC).timestamp()
            os.utime(source, (anchor, anchor))
            output = root / "export.jsonl"
            since = datetime(2024, 12, 31, 23, tzinfo=UTC)
            until = datetime(2025, 1, 1, 1, tzinfo=UTC)
            self.assertEqual(collect("authlog", output, since, until, source, "UTC"), (2, 0))
            self.assertNotIn(b"DEMO_ONLY", output.read_bytes())
            events, report = import_events(windows=[], linux=[output, output])
            self.assertEqual((report.imported, report.duplicates), (2, 2))
            self.assertEqual(events[0].timestamp, since)
            self.assertEqual(events[1].timestamp.microsecond, 100001)

    @patch("authcorrelator.collect_linux.subprocess.run")
    def test_journal_filters_range_and_projects_fields(self, run):
        since = datetime(2025, 1, 1, tzinfo=UTC)
        until = datetime(2025, 1, 1, 1, tzinfo=UTC)

        def fake_journal(command, *, stdout, **kwargs):
            self.assertEqual(command[0], "journalctl")
            self.assertIn("--identifier=sshd", command)
            self.assertIn("--identifier=sshd-session", command)
            for time in (since, until):
                row = {"__REALTIME_TIMESTAMP": str(int(time.timestamp()) * 1_000_000),
                       "__CURSOR": "demo", "_HOSTNAME": "ubuntu-lab.example.invalid",
                       "MESSAGE": "Accepted publickey for demo from 192.0.2.5 port 49920 ssh2: fingerprint",
                       "UNRELATED": "remove-this"}
                stdout.write(json.dumps(row).encode() + b"\n")
            return subprocess.CompletedProcess(command, 0, stderr=b"")

        run.side_effect = fake_journal
        with TemporaryDirectory() as temporary:
            output = Path(temporary) / "export.jsonl"
            self.assertEqual(collect("journal", output, since, until, Path("unused"), None), (1, 0))
            record = json.loads(output.read_bytes())
            self.assertNotIn("UNRELATED", record)
            self.assertNotIn("fingerprint", record["message"])
            self.assertEqual(parse_linux(record).timestamp, since)

    @patch("authcorrelator.collect_linux.subprocess.run")
    def test_journal_missing_permission_does_not_create_successful_export(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stderr=b"Hint: You are currently not seeing messages from the system.")
        with TemporaryDirectory() as temporary:
            output = Path(temporary) / "export.jsonl"
            since = datetime(2025, 1, 1, tzinfo=UTC)
            until = datetime(2025, 1, 1, 1, tzinfo=UTC)
            with self.assertRaises(PermissionError):
                collect("journal", output, since, until, Path("unused"), None)
            self.assertFalse(output.exists())
