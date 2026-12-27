import json
import tempfile
import unittest
from pathlib import Path

from scanner.browser import Observation
from scanner.core import CASES, run_scan, write_reports


class FakeValidator:
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.calls = 0

    def observe(self, url: str, token: str) -> Observation:
        self.calls += 1
        injected = "/reflected?" in url
        if not injected:
            return Observation(executed=False)
        if self.mode == "reflection_only":
            return Observation(executed=False)
        if self.mode == "initial_only" and self.calls == 2:
            return Observation(executed=True, canary=token, dom_canary=token)
        if self.mode == "execute":
            return Observation(executed=True, canary=token, dom_canary=token)
        return Observation(executed=False)


class ScannerTests(unittest.TestCase):
    def scan(self, mode: str):
        return run_scan(
            "http://127.0.0.1:8000",
            cases=(CASES[0],),
            validator=FakeValidator(mode),
        )

    def test_execution_must_replay_in_fresh_context(self) -> None:
        result = self.scan("execute")[0]
        self.assertEqual(result.status, "vulnerable")
        self.assertTrue(result.replayed)
        self.assertIsNotNone(result.canary)

    def test_reflection_alone_is_not_a_finding(self) -> None:
        result = self.scan("reflection_only")[0]
        self.assertEqual(result.status, "not_detected")
        self.assertFalse(result.replayed)

    def test_initial_execution_without_replay_is_inconclusive(self) -> None:
        result = self.scan("initial_only")[0]
        self.assertEqual(result.status, "inconclusive")
        self.assertFalse(result.replayed)

    def test_reports_include_execution_proof(self) -> None:
        results = self.scan("execute")
        with tempfile.TemporaryDirectory() as directory:
            json_path, markdown_path = write_reports(results, "http://127.0.0.1:8000", directory)
            report = json.loads(Path(json_path).read_text(encoding="utf-8"))
            markdown = Path(markdown_path).read_text(encoding="utf-8")
        self.assertEqual(report["summary"]["findings"], 1)
        self.assertEqual(report["scope"], "loopback-only")
        self.assertIn("Execution proof", markdown)


if __name__ == "__main__":
    unittest.main()
