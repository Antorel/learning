import base64
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from authcorrelator.parsers import parse_windows

COLLECTOR = Path(__file__).resolve().parents[1] / "scripts/windows/collect_windows.ps1"
HARNESS = r"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
function Get-WinEvent {
    [CmdletBinding()]
    param([string]$LogName, [string]$FilterXPath, [switch]$Oldest)
    $expected = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime >= '2025-01-01T00:00:00.1234567Z' and @SystemTime < '2025-01-01T00:01:00.0000000Z']]]"
    if ($LogName -cne 'Security' -or $FilterXPath -cne $expected -or -not $Oldest) { throw "Unexpected query: $FilterXPath" }
    if ($env:AUTHCOLLECT_MODE -eq 'empty') {
        Write-Error -Message 'No matching records' -ErrorId 'NoMatchingEventsFound'
        return
    }
    if ($env:AUTHCOLLECT_MODE -eq 'failure') {
        throw [Exception]::new('Test outer error', [UnauthorizedAccessException]::new('Test inner error'))
    }
    $times = @('2025-01-01T00:00:00.1234566Z', '2025-01-01T06:00:00.1234567+06:00',
               '2024-12-31T20:00:59.9999999-04:00', '2025-01-01T00:01:00.0000000Z')
    for ($index = 0; $index -lt $times.Count; $index++) {
        $code = if ($index -le 1) { 4624 } else { 4625 }
        $timestamp = $times[$index]
        $xml = @"
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>$code</EventID><TimeCreated SystemTime="$timestamp"/><EventRecordID>$index</EventRecordID><Computer>lab.invalid</Computer></System><EventData><Data Name="TargetUserName">lab-user</Data><Data Name="IpAddress">-</Data><Data Name="LogonType">2</Data></EventData></Event>
"@
        $record = [pscustomobject]@{Payload = $xml}
        Add-Member -InputObject $record -MemberType ScriptMethod -Name ToXml -Value { $this.Payload }
        $record
    }
}
try {
    & $env:AUTHCOLLECT_SCRIPT -OutputPath $env:AUTHCOLLECT_OUTPUT -Since $env:AUTHCOLLECT_SINCE -Until $env:AUTHCOLLECT_UNTIL -Diagnostic
    exit $LASTEXITCODE
} catch {
    if ($_.CategoryInfo.Category -eq 'SecurityError' -and $_.FullyQualifiedErrorId -eq 'UnauthorizedAccess') {
        exit 77
    }
    throw
}
"""


@unittest.skipUnless(os.name == "nt", "Требуется PowerShell на Windows.")
class WindowsCollectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shells = [shell for name in ("powershell.exe", "pwsh.exe") if (shell := shutil.which(name))]
        if not cls.shells:
            raise unittest.SkipTest("PowerShell не найден.")

    def invoke(self, shell, output, mode="events", *, since="2025-01-01T06:00:00.1234567+06:00",
               until="2024-12-31T20:01:00-04:00"):
        env = {**os.environ, "AUTHCOLLECT_SCRIPT": str(COLLECTOR), "AUTHCOLLECT_OUTPUT": str(output),
               "AUTHCOLLECT_MODE": mode, "AUTHCOLLECT_SINCE": since, "AUTHCOLLECT_UNTIL": until}
        encoded = base64.b64encode(HARNESS.encode("utf-16-le")).decode("ascii")
        result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                                env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
        if result.returncode == 77:
            self.skipTest(f"Политика выполнения запрещает запуск сценария в {Path(shell).name}.")
        return result

    def test_offsets_exact_boundaries_and_jsonl_parsing(self):
        for shell in self.shells:
            with self.subTest(shell=shell), TemporaryDirectory() as temp:
                target = Path(temp) / "events.jsonl"
                result = self.invoke(shell, target)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Found=4 Exported=2 Published=True", result.stdout + result.stderr)
                rows = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([row["event_id"] for row in rows], [4624, 4625])
                self.assertEqual([row["timestamp"] for row in rows],
                                 ["2025-01-01T00:00:00.1234567Z", "2025-01-01T00:00:59.9999999Z"])
                self.assertEqual([parse_windows(row).outcome for row in rows], ["success", "failure"])

    def test_empty_query_and_diagnostic_failure(self):
        for shell in self.shells:
            with self.subTest(shell=shell), TemporaryDirectory() as temp:
                empty = Path(temp) / "empty.jsonl"
                result = self.invoke(shell, empty, "empty", since="2025-01-01T00:00:00.1234567Z",
                                     until="2025-01-01T00:01:00Z")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(empty.read_bytes(), b"")
                self.assertIn("Found=0 Exported=0 Published=True", result.stdout + result.stderr)
                failure = Path(temp) / "failure.jsonl"
                result = self.invoke(shell, failure, "failure")
                self.assertEqual(result.returncode, 1)
                self.assertIn("Test inner error", result.stdout + result.stderr)
                self.assertIn("Found=0 Exported=0 Published=False", result.stdout + result.stderr)
                self.assertEqual(list(Path(temp).iterdir()), [empty])

    def test_reversed_bounds_and_no_overwrite(self):
        for shell in self.shells:
            with self.subTest(shell=shell), TemporaryDirectory() as temp:
                target = Path(temp) / "events.jsonl"
                reversed_bounds = self.invoke(shell, target, since="2025-01-01T08:00:00+06:00")
                self.assertEqual(reversed_bounds.returncode, 1)
                self.assertFalse(target.exists())
                self.assertNotIn("XPath:", reversed_bounds.stdout + reversed_bounds.stderr)
                target.write_bytes(b"keep")
                conflict = self.invoke(shell, target)
                self.assertEqual(conflict.returncode, 1)
                self.assertEqual(target.read_bytes(), b"keep")
                self.assertNotIn("XPath:", conflict.stdout + conflict.stderr)
