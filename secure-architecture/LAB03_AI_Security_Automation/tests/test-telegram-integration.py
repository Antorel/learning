#!/usr/bin/env python3
"""Offline regression checks for the LAB03 integration; no credentials needed."""
import copy
import importlib.util
import io
import json
import ssl
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError, URLError

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("custom_telegram", HERE.parent / "scripts" / "telegram" / "custom-telegram.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)
SETTINGS = mod.read_json(HERE.parent / "configs" / "telegram.example.json")
SURICATA = {
    "rule": {"id": "86601", "level": 3, "groups": ["ids", "suricata"]},
    "agent": {"name": "test-sensor", "id": "001"},
    "data": {"event_type": "alert", "alert": {"signature_id": 1000001, "severity": 3},
             "src_ip": "192.0.2.10", "dest_ip": "198.51.100.20", "src_port": 50201,
             "dest_port": 8088, "proto": "TCP", "timestamp": "2026-12-13T10:00:00Z",
             "http": {"header": "sensitive-marker"}},
    "full_log": "raw-secret-marker",
}
WAZUH = {
    "rule": {"id": "5712", "level": 10, "groups": ["syslog", "sshd", "authentication_failures"]},
    "agent": {"name": "test-host", "id": "001"}, "data": {"srcip": "203.0.113.11"},
}
CREDS = {"token": "123456:" + "t" * 35, "chat_id": "-123456789"}
WAF = {
    "rule": {"id": "100112", "level": 5, "groups": ["lab03_waf"]},
    "agent": {"id": "001", "name": "ubuntu-lab"},
    "data": {"waf_source": "modsecurity", "waf_kind": "control", "waf_action": "blocked",
             "waf_mode": "On", "waf_transaction": "LAB03test2026-1", "waf_rule_id": "10013",
             "waf_http_method": "GET", "waf_http_status": 403, "waf_safe_uri": "/?secret=hidden",
             "srcip": "192.168.10.1", "dstip": "192.168.10.60"},
}


class IntegrationTests(unittest.TestCase):
    def test_suricata_compact_offset(self):
        alert = copy.deepcopy(SURICATA)
        alert["data"]["timestamp"] = "2026-12-13T12:49:06.351254+0000"
        self.assertIn("2026-12-13 12:49:06.351254+00:00", mod.render(mod.normalize(alert, SETTINGS)))
        self.assertEqual(mod.timestamp("2026-12-13T12:49:06-0530"), "2026-12-13 12:49:06-05:30")

    def test_waf_control_status_and_uri(self):
        event = mod.normalize(WAF, SETTINGS)
        text = mod.render(event)
        for value in ("TEST", "WAF / ModSecurity", "10013", "403", "Заблокировано", "LAB03test2026-1"):
            self.assertIn(value, text)
        self.assertNotIn("secret", text)
        alert = copy.deepcopy(WAF)
        alert["data"]["waf_mode"] = "DetectionOnly"
        self.assertIsNone(mod.normalize(alert, SETTINGS))

    def test_waf_dedup_distinguishes_detection_and_blocking(self):
        blocked = mod.normalize(WAF, SETTINGS)
        detected = dict(blocked, waf_action="detected", waf_status=200)
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "state.db"
            self.assertEqual(mod.reserve(db, detected, SETTINGS["limits"], 1000), "reserved")
            self.assertEqual(mod.reserve(db, blocked, SETTINGS["limits"], 1001), "reserved")
            self.assertEqual(mod.reserve(db, dict(blocked, waf_tx="new-unique-id"), SETTINGS["limits"], 1002), "duplicate")

    def test_render_suricata(self):
        event = mod.normalize(SURICATA, SETTINGS, True)
        result = mod.render(event)
        for expected in ("TEST", "🟢 LOW", "86601", "1000001", "8088", "test-sensor", "192.0.2.10"):
            self.assertIn(expected, result)
        self.assertIn("Лабораторный ICMP echo от Kali", result)
        for forbidden in ("sensitive-marker", "raw-secret-marker", "заблок"):
            self.assertNotIn(forbidden, result)

    def test_render_wazuh_missing_fields(self):
        event = mod.normalize(WAZUH, SETTINGS, True)
        result = mod.render(event)
        self.assertIn("🟠 HIGH", result)
        self.assertIn("5712", result)
        self.assertNotIn("IP назначения", result)

    def test_filter_levels_rule_ids_and_groups(self):
        for changes in ({"level": 2}, {"id": "5715"}, {"groups": ["authentication_failures"]}):
            alert = copy.deepcopy(WAZUH)
            alert["rule"].update(changes)
            self.assertIsNone(mod.normalize(alert, SETTINGS))
        self.assertIsNone(mod.normalize({}, SETTINGS))

    def test_filter_suricata_sid_and_severity(self):
        settings = copy.deepcopy(SETTINGS)
        settings["suricata"]["signature_ids"] = ["98765"]
        self.assertIsNone(mod.normalize(SURICATA, settings))
        settings["suricata"]["signature_ids"] = ["1000001"]
        settings["suricata"]["max_suricata_severity"] = 2
        self.assertIsNone(mod.normalize(SURICATA, settings))

    def test_automatic_test_flag_requires_dedicated_location(self):
        alert = copy.deepcopy(SURICATA)
        alert["data"]["lab03_test"] = mod.TEST_MARKER
        self.assertFalse(mod.normalize(alert, SETTINGS)["test"])
        alert["location"] = mod.TEST_LOCATION
        self.assertTrue(mod.normalize(alert, SETTINGS)["test"])
        self.assertIn("Обработана синтетическая запись", mod.render(mod.normalize(alert, SETTINGS)))

    def test_duplicate_ignores_source_port_and_honors_rate_limit(self):
        limits = dict(SETTINGS["limits"], messages_per_minute=1)
        a = mod.normalize(SURICATA, SETTINGS, True)
        b = mod.normalize(WAZUH, SETTINGS, True)
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "state.db"
            self.assertEqual(mod.reserve(db, a, limits, 1000), "reserved")
            self.assertEqual(mod.reserve(db, dict(a, src_port=9999), limits, 1001), "duplicate")
            self.assertEqual(mod.reserve(db, b, limits, 1002), "rate_limited")
            self.assertEqual(mod.reserve(db, b, limits, 1061), "reserved")
            self.assertEqual(mod.reserve(db, a, limits, 1241), "reserved")

    def test_http_429_and_network_retry(self):
        results = iter([URLError(OSError()), 429, {"ok": True, "result": {"message_id": 42}}])
        sleeps = []

        def request(*_):
            result = next(results)
            if result == 429:
                raise HTTPError("", 429, "", {}, io.BytesIO(b'{"parameters":{"retry_after":3}}'))
            if isinstance(result, Exception):
                raise result
            return result

        self.assertEqual(mod.deliver("TEST", CREDS, SETTINGS["limits"], request, sleeps.append), ("sent", "42"))
        self.assertEqual(sleeps, [1, 3])

    def test_429_over_budget_and_tls_are_not_retried(self):
        def limited(*_):
            raise HTTPError("", 429, "", {}, io.BytesIO(b'{"parameters":{"retry_after":90}}'))

        def bad_tls(*_):
            raise URLError(ssl.SSLError("certificate"))

        def no_sleep(_):
            self.fail("unexpected retry")

        self.assertEqual(mod.deliver("TEST", CREDS, SETTINGS["limits"], limited, no_sleep), ("http_429", None))
        self.assertEqual(mod.deliver("TEST", CREDS, SETTINGS["limits"], bad_tls, no_sleep), ("tls_error", None))

    def test_retry_budget_and_configuration(self):
        mod.validate(SETTINGS)
        attempts = []

        def offline(*_):
            attempts.append(1)
            raise URLError(OSError())

        self.assertEqual(mod.deliver("TEST", CREDS, SETTINGS["limits"], offline, lambda _: None), ("network_error", None))
        self.assertEqual(len(attempts), SETTINGS["limits"]["max_attempts"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
