import json
import threading
import unittest
import urllib.parse
import urllib.request

from lab.app import create_server


class LabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_server("127.0.0.1", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def fetch(self, path: str) -> str:
        with urllib.request.urlopen(self.base_url + path) as response:
            return response.read().decode("utf-8")

    def test_non_loopback_bind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            create_server("0.0.0.0", 0)

    def test_reflected_page_contains_untrusted_markup(self) -> None:
        payload = '<script>window.__xssBlenderCanary="lab"</script>'
        path = "/reflected?" + urllib.parse.urlencode({"message": payload})
        self.assertIn(payload, self.fetch(path))

    def test_safe_page_escapes_untrusted_markup(self) -> None:
        payload = '<script>window.__xssBlenderCanary="lab"</script>'
        path = "/safe?" + urllib.parse.urlencode({"message": payload})
        content = self.fetch(path)
        self.assertNotIn(payload, content)
        self.assertIn("&lt;script&gt;", content)

    def test_stored_comment_can_be_cleaned_up(self) -> None:
        request = urllib.request.Request(
            self.base_url + "/api/comments",
            data=urllib.parse.urlencode({"comment": "cleanup-me"}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(request) as response:
            comment_id = json.loads(response.read())["id"]
        self.assertIn("cleanup-me", self.fetch("/stored"))
        request = urllib.request.Request(
            self.base_url + f"/api/comments?id={comment_id}",
            method="DELETE",
        )
        with urllib.request.urlopen(request) as response:
            self.assertEqual(response.status, 204)
        self.assertNotIn("cleanup-me", self.fetch("/stored"))


if __name__ == "__main__":
    unittest.main()
