import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from lab.app import create_server
from scanner.core import run_scan, write_reports


@unittest.skipUnless(
    os.environ.get("XSS_BLENDER_BROWSER_TESTS") == "1",
    "Set XSS_BLENDER_BROWSER_TESTS=1 after installing Chromium",
)
class BrowserIntegrationTests(unittest.TestCase):
    def test_seeded_lab_findings_and_cleanup(self) -> None:
        server = create_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        target = f"http://127.0.0.1:{server.server_port}"
        try:
            results = run_scan(target)
            statuses = {result.name: result.status for result in results}
            self.assertEqual(statuses["reflected-query"], "vulnerable")
            self.assertEqual(statuses["stored-comment"], "vulnerable")
            self.assertEqual(statuses["dom-hash"], "vulnerable")
            self.assertEqual(statuses["safe-control"], "control_passed")
            self.assertEqual(server.state.list_comments(), [])
            with tempfile.TemporaryDirectory() as directory:
                json_path, _ = write_reports(results, target, directory)
                report = json.loads(Path(json_path).read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["findings"], 3)
            self.assertEqual(report["summary"]["controls_passed"], 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
