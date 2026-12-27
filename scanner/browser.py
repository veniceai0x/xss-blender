from __future__ import annotations

from dataclasses import dataclass

from .scope import ScopeError, ensure_loopback_url


@dataclass(frozen=True)
class Observation:
    executed: bool
    canary: str | None = None
    dom_canary: str | None = None
    error: str | None = None


class BrowserValidator:
    def __enter__(self) -> "BrowserValidator":
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as error:
            raise RuntimeError(
                "Playwright is required; install requirements.txt and run playwright install chromium"
            ) from error
        self._playwright = sync_playwright().start()
        self.browser = self._playwright.chromium.launch(
            headless=True,
            args=["--disable-dev-shm-usage"],
        )
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if getattr(self, "browser", None) is not None:
            self.browser.close()
        if getattr(self, "_playwright", None) is not None:
            self._playwright.stop()

    def observe(self, url: str, token: str) -> Observation:
        ensure_loopback_url(url)
        if getattr(self, "browser", None) is None:
            raise RuntimeError("BrowserValidator must be entered before use")
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

        context = self.browser.new_context()
        request_count = 0

        def guard_route(route) -> None:
            nonlocal request_count
            request_count += 1
            request_url = route.request.url
            if request_count > 50 or not request_url.startswith(("http://", "https://")):
                route.abort()
                return
            try:
                ensure_loopback_url(request_url)
            except ScopeError:
                route.abort()
                return
            route.continue_()

        context.route("**/*", guard_route)
        page = context.new_page()
        page.on("dialog", lambda dialog: dialog.dismiss())
        page.add_init_script("window.__xssBlenderCanary = undefined;")
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=10000)
            try:
                page.wait_for_function(
                    "token => window.__xssBlenderCanary === token && document.documentElement.getAttribute('data-xss-blender-canary') === token",
                    arg=token,
                    timeout=2000,
                )
            except PlaywrightTimeoutError:
                pass
            canary = page.evaluate("window.__xssBlenderCanary ?? null")
            dom_canary = page.evaluate(
                "document.documentElement.getAttribute('data-xss-blender-canary')"
            )
            return Observation(
                executed=canary == token and dom_canary == token,
                canary=canary,
                dom_canary=dom_canary,
            )
        except Exception as error:
            return Observation(executed=False, error=str(error))
        finally:
            context.close()
