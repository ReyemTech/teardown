"""Constrained Chromium capture for public pages."""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit
from collections.abc import Awaitable, Callable

from .evidence import EvidenceStore, contains_secret
from .http_client import USER_AGENT
from .safety import has_sensitive_query


def browser_request_allowed(url: str, method: str, headers: dict[str, str],
                            host: str, *, cookies_present: bool = False) -> bool:
    """Fail closed on credential-bearing browser requests."""
    parts = urlsplit(url)
    sensitive_headers = {"cookie", "authorization", "proxy-authorization", "x-api-key"}
    return (method in {"GET", "HEAD"} and parts.scheme in {"http", "https"}
            and parts.hostname == host and not parts.username and not parts.password
            and not has_sensitive_query(url) and not cookies_present
            and not any(key.lower() in sensitive_headers for key in headers))


async def capture_browser(url: str, store: EvidenceStore, prefix: str,
                          *, timeout_ms: int = 15000,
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
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            context = await browser.new_context(user_agent=USER_AGENT,
                                                service_workers="block", accept_downloads=False,
                                                viewport={"width": 1440, "height": 900})
            page = await context.new_page()
            lock = asyncio.Lock()
            requests = 0

            async def route_request(route):
                nonlocal requests
                request = route.request
                try:
                    headers = await request.all_headers()
                    cookies_present = bool(await context.cookies(request.url))
                except Exception:
                    store.errors.append("Chromium request blocked: headers or cookies unavailable")
                    await route.abort()
                    return
                if (requests >= 60 or not browser_request_allowed(
                    request.url, request.method, headers, host,
                    cookies_present=cookies_present,
                )):
                    store.errors.append("Chromium request blocked: credential, scope, method, or request cap")
                    await route.abort()
                    return
                async with lock:
                    requests += 1
                    if pace:
                        await pace()
                    else:
                        await asyncio.sleep(0.125)
                    await route.continue_()

            await page.route("**/*", route_request)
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
