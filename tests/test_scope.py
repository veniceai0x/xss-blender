import unittest

from scanner.core import run_scan
from scanner.scope import ScopeError, ensure_loopback_url


class ScopeTests(unittest.TestCase):
    def test_loopback_urls_are_allowed(self) -> None:
        for url in (
            "http://127.0.0.1:8000",
            "http://[::1]:8000",
            "http://localhost:8000",
        ):
            with self.subTest(url=url):
                ensure_loopback_url(url)

    def test_non_loopback_urls_are_rejected(self) -> None:
        for url in (
            "https://example.com",
            "http://0.0.0.0:8000",
            "http://192.168.1.10:8000",
            "ftp://127.0.0.1:8000",
            "http://user@127.0.0.1:8000",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ScopeError):
                    ensure_loopback_url(url)

    def test_scan_rejects_external_target_before_browser_startup(self) -> None:
        with self.assertRaises(ScopeError):
            run_scan("https://example.com")


if __name__ == "__main__":
    unittest.main()
