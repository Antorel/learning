"""Local regression tests of sanitized ModSecurity AHZ parsing."""
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "scripts" / "waf" / "normalize-waf.py"
spec = importlib.util.spec_from_file_location("normalize_waf", path)
waf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(waf)

HEADER = "--ab-A--\n[13/Dec/2026:12:30:00.123456 +0000] local-fixture-01 192.0.2.1 1234 192.0.2.2 8080\n--ab-H--\n"
FOOTER = '\n--ab-Z--\n'

class NormalizeTests(unittest.TestCase):
    def test_incomplete_ignored(self):
        self.assertEqual([], list(waf.audit_records(HEADER)))

    def test_sanitized_access(self):
        access = waf.access_records("x [t] GET 403 1 local-fixture-01 /sensitive")
        self.assertEqual(("GET", 403, "/[redacted]"), access["local-fixture-01"])

    def test_intervention_vs_detection(self):
        for mode, expected in (("ENABLED", "blocked"), ("DETECTION_ONLY", "detected")):
            with self.subTest(mode=mode):
                data = HEADER + f'Engine-Mode: "{mode}"\nAction: Intercepted\nMessage: fixture [id "10013"]' + FOOTER
                event = waf.normalize(next(waf.audit_records(data)), ("GET", 403, "/"))
                self.assertEqual(expected, event["waf_action"])
                self.assertEqual("10013", event["waf_rule_id"])
                self.assertTrue(event["timestamp"].endswith("+00:00"))

if __name__ == "__main__":
    unittest.main()
