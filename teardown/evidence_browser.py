"""Constrained Chromium capture for public pages."""

from __future__ import annotations

import asyncio
from urllib.parse import urljoin, urlsplit
from collections.abc import Awaitable, Callable

from .evidence import EvidenceStore, contains_secret
from .http_client import HttpClient, USER_AGENT
from .safety import has_sensitive_query, is_sensitive_name

_MAX_BROWSER_REQUESTS = 60
_MAX_REDIRECTS = 10
_MAX_RESOURCE_BYTES = 4_000_000
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def browser_request_allowed(url: str, method: str, headers: dict[str, str],
                            host: str, *, cookies_present: bool = False) -> bool:
    """Fail closed on credential-bearing browser requests."""
    parts = urlsplit(url)
    return (method in {"GET", "HEAD"} and parts.scheme in {"http", "https"}
            and parts.hostname == host and not parts.username and not parts.password
            and not has_sensitive_query(url) and not cookies_present
            and not any(is_sensitive_name(key) for key in headers))


class BrowserRequestGuard:
    """Fetch each browser hop explicitly so no redirect escapes route checks."""

    def __init__(self, context, host: str, store: EvidenceStore, *,
                 fetch_one: Callable[..., Awaitable],
                 pace: Callable[[], Awaitable[None]] | None = None) -> None:
        self.context = context
        self.host = host
        self.store = store
        self.fetch_one = fetch_one
        self.pace = pace
        self.requests = 0
        self.lock = asyncio.Lock()

    async def handle(self, route) -> None:
        request = route.request
        try:
            headers = await request.all_headers()
        except Exception:
            self.store.errors.append("Chromium request blocked: headers unavailable")
            await route.abort()
            return
        # Host, Cookie and transfer headers are owned by the transport. They
        # must be recalculated for each explicit redirect hop.
        fetch_headers = {key: value for key, value in headers.items()
                         if key.lower() not in {"host", "cookie", "content-length"}}
        current_url = request.url
        method = request.method
        for hop in range(_MAX_REDIRECTS + 1):
            try:
                cookies_present = bool(await self.context.cookies(current_url))
            except Exception:
                self.store.errors.append("Chromium request blocked: cookies unavailable")
                await route.abort()
                return
            if not browser_request_allowed(current_url, method, headers, self.host,
                                           cookies_present=cookies_present):
                self.store.errors.append("Chromium request blocked: credential, scope, or method")
                await route.abort()
                return
            async with self.lock:
                if self.requests >= _MAX_BROWSER_REQUESTS:
                    self.store.errors.append("Chromium request blocked: request cap")
                    await route.abort()
                    return
                self.requests += 1
                if self.pace:
                    await self.pace()
                response = await self.fetch_one(
                    method, current_url, expected_host=self.host,
                    headers=fetch_headers, max_bytes=_MAX_RESOURCE_BYTES)
            if response.status is None:
                self.store.errors.append("Chromium request blocked: fetch failed")
                await route.abort()
                return
            response_headers = {key.lower(): value for key, value in response.headers.items()}
            if response.truncated or len(response.body) > _MAX_RESOURCE_BYTES:
                self.store.errors.append("Chromium resource blocked: size cap")
                await route.abort()
                return
            if 300 <= response.status < 400:
                location = response_headers.get("location")
                if (response.status not in _REDIRECT_STATUSES or not location
                        or response_headers.get("set-cookie") or hop >= _MAX_REDIRECTS):
                    self.store.errors.append("Chromium redirect blocked: unsafe redirect")
                    await route.abort()
                    return
                current_url = urljoin(current_url, location)
                continue
            clean_headers = {key: value for key, value in response.headers.items()
                             if key.lower() not in {"connection", "content-encoding",
                                                    "content-length", "transfer-encoding"}}
            await route.fulfill(status=response.status, headers=clean_headers, body=response.body)
            return


async def capture_browser(url: str, store: EvidenceStore, prefix: str,
                          *, timeout_ms: int = 15000,
                          fetcher: HttpClient | None = None,
                          pace: Callable[[], Awaitable[None]] | None = None) -> None:
    """Capture one same-host page. Report missing Chromium as partial evidence."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        store.errors.append("Playwright unavailable; install tech-teardown[evidence]")
        return
    host = urlsplit(url).hostname
    if not host or not browser_request_allowed(url, "GET", {}, host):
        store.errors.append("Chromium navigation blocked: unsafe URL")
        return
    client = fetcher or HttpClient(root_domain=host, retries=0)
    created_client = fetcher is None
    try:
        if created_client:
            await client.__aenter__()
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            context = await browser.new_context(user_agent=USER_AGENT,
                                                service_workers="block", accept_downloads=False,
                                                viewport={"width": 1440, "height": 900})
            page = await context.new_page()
            guard = BrowserRequestGuard(context, host, store,
                                        fetch_one=client.browser_fetch_one, pace=pace)
            await page.route("**/*", guard.handle)
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            await page.wait_for_timeout(500)
            dom = await page.content()
            encoded = dom.encode("utf-8")
            if contains_secret(encoded):
                store.errors.append(f"Browser artifacts omitted for sensitive DOM: {host}")
                await browser.close()
                return
            store.save_bytes(f"{prefix}/rendered.html", encoded, source_url=url)
            cdp = await context.new_cdp_session(page)
            mhtml = await cdp.send("Page.captureSnapshot", {"format": "mhtml"})
            store.save_bytes(f"{prefix}/page.mhtml", mhtml["data"].encode(), source_url=url)
            full_page = await page.evaluate("document.documentElement.scrollHeight < 15000")
            if not full_page:
                store.errors.append(f"Screenshot height capped for {host}")
            store.save_bytes(f"{prefix}/desktop.png", await page.screenshot(full_page=full_page),
                             source_url=url, sanitize=False,
                             safety_note="binary visual; DOM pattern screen only; review before sharing")
            store.save_bytes(f"{prefix}/page.pdf", await page.pdf(print_background=True),
                             source_url=url, sanitize=False,
                             safety_note="binary visual; DOM pattern screen only; review before sharing")
            await page.set_viewport_size({"width": 390, "height": 844})
            store.save_bytes(f"{prefix}/mobile.png", await page.screenshot(full_page=full_page),
                             source_url=url, sanitize=False,
                             safety_note="binary visual; DOM pattern screen only; review before sharing")
            await browser.close()
    except Exception as exc:  # browser runtime and navigation failures are partial evidence
        store.errors.append(f"Chromium capture failed for {host}: {type(exc).__name__}")
    finally:
        if created_client:
            await client.__aexit__(None, None, None)
