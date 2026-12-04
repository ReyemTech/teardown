"""Constrained Chromium capture for public pages."""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin, urlsplit
from collections.abc import Awaitable, Callable

from .evidence import (EvidenceStore, contains_secret, contains_visual_secret,
                       exposes_masked_visual_metadata, mask_public_visual_metadata)
from .http_client import Fetcher, HttpClient, USER_AGENT
from .safety import has_sensitive_query, is_sensitive_name

_MAX_BROWSER_REQUESTS = 60
_MAX_REDIRECTS = 10
_MAX_RESOURCE_BYTES = 4_000_000
_MAX_BROWSER_ARTIFACT_BYTES = 16_000_000
_MAX_BROWSER_FRAMES = 16
_MAX_FRAME_HTML_BYTES = 4_000_000
_MAX_VISUAL_MATERIAL_BYTES = 8_000_000
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_BOUNDED_FRAME_HTML = r"""() => {
    const html = document.documentElement.outerHTML;
    return html.length <= 4000000 ? html : null;
}"""
_BOUNDED_FRAME_MARKUP = r"""() => {
    const html = document.documentElement.outerHTML;
    if (html.length > 4000000) return null;
    const pieces = [html];
    const roots = [document];
    let characters = html.length;
    let visited = 0;
    while (roots.length) {
        for (const node of roots.pop().querySelectorAll('*')) {
            if (++visited > 20000) return null;
            const shadowRoot = node.shadowRoot;
            if (shadowRoot) {
                const shadowMarkup = shadowRoot.innerHTML;
                characters += shadowMarkup.length;
                if (characters > 4000000) return null;
                pieces.push(shadowMarkup);
                roots.push(shadowRoot);
            }
        }
    }
    return pieces.join('\n');
}"""
_POPULATED_CREDENTIAL_INPUT = r"""() => {
    const credentialName = /(?:cookie|authorization|auth|api[-_]?key|(?:^|[-_])key(?:$|[-_])|token|secret|password|credential|session|signature|(?:^|[-_])sig(?:$|[-_]))/i;
    const credentialAutocomplete = /(?:^|\s)(?:current-password|new-password|one-time-code)(?:\s|$)/i;
    const roots = [document];
    let visited = 0;
    while (roots.length) {
        for (const node of roots.pop().querySelectorAll('*')) {
            if (++visited > 20000) return true;
            if (node.tagName === 'INPUT' && node.value !== '' &&
                (node.type.toLowerCase() === 'password' ||
                 credentialName.test(node.name) || credentialName.test(node.id) ||
                 credentialAutocomplete.test(node.autocomplete))) return true;
            if (node.shadowRoot) roots.push(node.shadowRoot);
        }
    }
    return false;
}"""


async def _has_populated_browser_input(page) -> bool:
    """Inspect every frame; an unavailable frame makes visual capture unsafe."""
    try:
        frames = list(page.frames)
        if not frames or len(frames) > _MAX_BROWSER_FRAMES:
            return True
        for frame in frames:
            if await frame.evaluate(_POPULATED_CREDENTIAL_INPUT):
                return True
    except Exception:
        return True
    return False


async def _unsafe_browser_frames(page, masked_values: set[bytes] | None = None) -> bool:
    """Inspect bounded rendered markup in every frame, including ordinary text."""
    try:
        frames = list(page.frames)
        if not frames or len(frames) > _MAX_BROWSER_FRAMES:
            return True
        for frame in frames:
            html = await frame.evaluate(_BOUNDED_FRAME_MARKUP)
            if not isinstance(html, str):
                return True
            encoded = html.encode("utf-8")
            # HTTP HTML was already masked before fulfillment. Rendered markup
            # can also come from data: frames or DOM insertions that bypass it.
            if (len(encoded) > _MAX_FRAME_HTML_BYTES or contains_secret(encoded, text_hint=True)
                    or exposes_masked_visual_metadata(encoded, masked_values or set())):
                return True
    except Exception:
        return True
    return False


async def _browser_screen_reason(page, masked_values: set[bytes] | None = None) -> str | None:
    if await _has_populated_browser_input(page):
        return "populated credential input"
    if await _unsafe_browser_frames(page, masked_values):
        return "sensitive frame"
    return None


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
                 fetch_one: Callable[..., Awaitable], visual_only: bool = False) -> None:
        self.context = context
        self.host = host
        self.store = store
        self.fetch_one = fetch_one
        self.visual_only = visual_only
        self.requests = 0
        self.lock = asyncio.Lock()
        self.incomplete = False
        self.sensitive_resource = False
        self.masked_values: set[bytes] = set()
        self._visual_material: list[tuple[bytes, str]] = []
        self._visual_material_bytes = 0

    async def handle(self, route) -> None:
        request = route.request
        current_url = request.url
        method = request.method
        is_navigation = getattr(request, "is_navigation_request", lambda: False)()

        async def block(reason: str) -> None:
            # Frame navigations are navigation requests too; a blocked local
            # iframe leaves the parent capture incomplete.
            if urlsplit(current_url).hostname == self.host:
                self.incomplete = True
            self.store.errors.append(reason)
            await route.abort()

        try:
            headers = await request.all_headers()
        except Exception:
            await block("Chromium request blocked: headers unavailable")
            return
        # Host, Cookie and transfer headers are owned by the transport. They
        # must be recalculated for each explicit redirect hop.
        fetch_headers = {key: value for key, value in headers.items()
                         if key.lower() not in {"host", "cookie", "content-length"}}
        if getattr(request, "redirected_from", None) is not None:
            await block("Chromium request blocked: browser redirect")
            return
        for hop in range(_MAX_REDIRECTS + 1):
            try:
                cookies_present = bool(await self.context.cookies(current_url))
            except Exception:
                await block("Chromium request blocked: cookies unavailable")
                return
            if not browser_request_allowed(current_url, method, headers, self.host,
                                           cookies_present=cookies_present):
                await block("Chromium request blocked: credential, scope, or method")
                return
            async with self.lock:
                if self.requests >= _MAX_BROWSER_REQUESTS:
                    await block("Chromium request blocked: request cap")
                    return
                self.requests += 1
            response = await self.fetch_one(
                method, current_url, expected_host=self.host,
                headers=fetch_headers, max_bytes=_MAX_RESOURCE_BYTES)
            if response.status is None:
                await block("Chromium request blocked: fetch failed")
                return
            response_headers = {key.lower(): value for key, value in response.headers.items()}
            if response.truncated or len(response.body) > _MAX_RESOURCE_BYTES:
                await block("Chromium resource blocked: size cap")
                return
            if 300 <= response.status < 400:
                location = response_headers.get("location")
                destination = urljoin(current_url, location) if location else ""
                if (response.status not in _REDIRECT_STATUSES or not location
                        or response_headers.get("set-cookie") or hop >= _MAX_REDIRECTS
                        or not browser_request_allowed(destination, method, {}, self.host)):
                    await block("Chromium redirect blocked: unsafe redirect")
                    return
                if is_navigation:
                    await block("Chromium navigation changed after preflight")
                    return
                # Fulfilling the original route with the terminal body leaves
                # Chromium resolving CSS and module imports against the wrong URL.
                await block("Chromium subresource redirect blocked: effective URL unavailable")
                return
            content_type = response_headers.get("content-type", "")
            mime = content_type.split(";", 1)[0].strip().lower()
            html_response = (mime in {"text/html", "application/xhtml+xml"}
                             or (not mime and is_navigation))
            binary_media = (mime.startswith(("image/", "font/", "audio/", "video/"))
                            and mime != "image/svg+xml")
            if self.visual_only and html_response:
                sensitive = contains_visual_secret(
                    response.body, content_type=content_type or "text/html")
            elif self.visual_only and mime in {"text/javascript", "application/javascript",
                                               "application/x-javascript"}:
                sensitive = contains_visual_secret(response.body, content_type=content_type)
            else:
                sensitive = contains_secret(response.body, content_type=content_type)
            if not binary_media and sensitive:
                self.incomplete = True
                self.sensitive_resource = True
                await block("Chromium resource blocked: sensitive content")
                return
            try:
                body = (mask_public_visual_metadata(response.body,
                                                    removed_values=self.masked_values)
                        if self.visual_only and html_response else response.body)
            except ValueError:
                self.incomplete = True
                self.sensitive_resource = True
                await block("Chromium resource blocked: sensitive content")
                return
            if self.visual_only and not binary_media and (
                    html_response or mime.startswith("text/") or mime in {"application/javascript",
                                                      "application/x-javascript", "image/svg+xml"}):
                self._visual_material_bytes += len(body)
                if (self._visual_material_bytes > _MAX_VISUAL_MATERIAL_BYTES
                        or exposes_masked_visual_metadata(body, self.masked_values,
                                                           content_type=content_type)
                        or any(exposes_masked_visual_metadata(
                            prior_body, self.masked_values, content_type=prior_content_type)
                            for prior_body, prior_content_type in self._visual_material)):
                    self.incomplete = True
                    self.sensitive_resource = True
                    await block("Chromium resource blocked: sensitive content")
                    return
                self._visual_material.append((body, content_type))
            if len(body) > _MAX_RESOURCE_BYTES:
                self.incomplete = True
                await block("Chromium resource blocked: size cap")
                return
            clean_headers = {key: value for key, value in response.headers.items()
                             if key.lower() not in {"connection", "content-encoding",
                                                    "content-length", "transfer-encoding",
                                                    "set-cookie", "set-cookie2"}}
            await route.fulfill(status=response.status, headers=clean_headers, body=body)
            return


async def resolve_browser_navigation(url: str, host: str, store: EvidenceStore,
                                     fetch_one: Callable[..., Awaitable]) -> str | None:
    """Resolve the initial navigation before Chromium sees any redirect."""
    current_url = url
    for hop in range(_MAX_REDIRECTS + 1):
        if not browser_request_allowed(current_url, "GET", {}, host):
            store.errors.append("Chromium navigation blocked: unsafe redirect")
            return None
        response = await fetch_one("GET", current_url, expected_host=host,
                                   headers={}, max_bytes=_MAX_RESOURCE_BYTES)
        if response.status is None or response.truncated or len(response.body) > _MAX_RESOURCE_BYTES:
            store.errors.append("Chromium navigation blocked: fetch failed or size cap")
            return None
        if 300 <= response.status < 400:
            headers = {key.lower(): value for key, value in response.headers.items()}
            location = headers.get("location")
            if (response.status not in _REDIRECT_STATUSES or not location
                    or headers.get("set-cookie") or hop >= _MAX_REDIRECTS):
                store.errors.append("Chromium navigation blocked: unsafe redirect")
                return None
            current_url = urljoin(current_url, location)
            continue
        return current_url
    return None


async def capture_browser(url: str, store: EvidenceStore, prefix: str,
                          *, timeout_ms: int = 15000,
                          fetcher: Fetcher | None = None,
                          visual_only: bool = False) -> None:
    """Capture one same-host page. Report missing Chromium as partial evidence."""
    host = urlsplit(url).hostname
    if fetcher is not None and not callable(getattr(fetcher, "browser_fetch_one", None)):
        store.errors.append("Chromium capture omitted: browser fetch unavailable")
        store.errors.append(f"Browser artifacts omitted for browser fetch unavailable: {host}")
        return
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        store.errors.append(f"Playwright unavailable for {host}: install tech-teardown[evidence]")
        return
    if not host or not browser_request_allowed(url, "GET", {}, host):
        store.errors.append("Chromium navigation blocked: unsafe URL")
        store.errors.append(f"Browser artifacts omitted for unsafe navigation: {host}")
        return
    client = fetcher or HttpClient(root_domain=host, retries=0)
    created_client = fetcher is None
    try:
        if created_client:
            await client.__aenter__()
        navigation_url = await resolve_browser_navigation(
            url, host, store, client.browser_fetch_one)
        if navigation_url is None:
            store.errors.append(f"Browser artifacts omitted for navigation preflight: {host}")
            return
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            context = await browser.new_context(user_agent=USER_AGENT,
                                                service_workers="block", accept_downloads=False,
                                                java_script_enabled=not visual_only,
                                                viewport={"width": 1440, "height": 900})
            guard = BrowserRequestGuard(context, host, store,
                                        fetch_one=client.browser_fetch_one,
                                        visual_only=visual_only)
            # Context routing also covers the first request of a popup. A
            # page route only attaches after that initial navigation starts.
            await context.route("**/*", guard.handle)
            route_web_socket = getattr(context, "route_web_socket", None)
            if route_web_socket is None:
                store.errors.append("Chromium capture omitted: WebSocket routing unavailable")
                store.errors.append(f"Browser artifacts omitted for WebSocket routing unavailable: {host}")
                await browser.close()
                return

            async def block_web_socket(route) -> None:
                await route.close()

            try:
                await route_web_socket(re.compile(r"^wss?://", re.I), block_web_socket)
            except Exception:
                store.errors.append("Chromium capture omitted: WebSocket routing failed")
                store.errors.append(f"Browser artifacts omitted for WebSocket routing failed: {host}")
                await browser.close()
                return
            page = await context.new_page()
            try:
                await page.goto(navigation_url, wait_until="domcontentloaded", timeout=timeout_ms)
            except Exception:
                # Aborting the main resource raises from goto before the usual
                # post-navigation guard check can classify the omission.
                if guard.sensitive_resource:
                    store.errors.append(f"Browser artifacts omitted for sensitive resource: {host}")
                    await browser.close()
                    return
                raise
            await page.wait_for_timeout(500)
            if guard.incomplete:
                reason = "sensitive resource" if guard.sensitive_resource else "incomplete capture"
                store.errors.append(f"Browser artifacts omitted for {reason}: {host}")
                await browser.close()
                return
            screen_reason = await _browser_screen_reason(page, guard.masked_values)
            if screen_reason:
                store.errors.append(f"Browser artifacts omitted for {screen_reason}: {host}")
                await browser.close()
                return
            artifacts: list[tuple[str, bytes, bool, str | None]] = []
            staged_bytes = 0

            def stage(name: str, data: bytes, *, sanitize: bool = True,
                      safety_note: str | None = None) -> None:
                nonlocal staged_bytes
                staged_bytes += len(data)
                if (len(data) > _MAX_BROWSER_ARTIFACT_BYTES
                        or staged_bytes > store.max_bytes):
                    raise OverflowError("browser artifact budget exceeded")
                artifacts.append((name, data, sanitize, safety_note))

            dom = await page.evaluate(_BOUNDED_FRAME_HTML)
            if not isinstance(dom, str):
                store.errors.append(f"Browser artifacts omitted for sensitive frame: {host}")
                await browser.close()
                return
            encoded = dom.encode("utf-8")
            if (len(encoded) > _MAX_FRAME_HTML_BYTES or contains_secret(encoded, text_hint=True)
                    or exposes_masked_visual_metadata(encoded, guard.masked_values)):
                store.errors.append(f"Browser artifacts omitted for sensitive DOM: {host}")
                await browser.close()
                return
            try:
                if not visual_only:
                    stage(f"{prefix}/rendered.html", encoded)
                    cdp = await context.new_cdp_session(page)
                    mhtml = await cdp.send("Page.captureSnapshot", {"format": "mhtml"})
                    stage(f"{prefix}/page.mhtml", mhtml["data"].encode())
                full_page = await page.evaluate("document.documentElement.scrollHeight < 15000")
                if not full_page:
                    store.errors.append(f"Screenshot height capped for {host}")
                visual_note = "binary visual; DOM pattern screen only; review before sharing"
                stage(f"{prefix}/desktop.png", await page.screenshot(full_page=full_page),
                      sanitize=False, safety_note=visual_note)
                stage(f"{prefix}/page.pdf", await page.pdf(print_background=True),
                      sanitize=False, safety_note=visual_note)
                await page.set_viewport_size({"width": 390, "height": 844})
                screen_reason = await _browser_screen_reason(page, guard.masked_values)
                if screen_reason:
                    store.errors.append(f"Browser artifacts omitted for {screen_reason}: {host}")
                    await browser.close()
                    return
                stage(f"{prefix}/mobile.png", await page.screenshot(full_page=full_page),
                      sanitize=False, safety_note=visual_note)
            except OverflowError:
                store.errors.append(f"Browser artifacts omitted for size cap: {host}")
                await browser.close()
                return
            screen_reason = await _browser_screen_reason(page, guard.masked_values)
            if screen_reason:
                store.errors.append(f"Browser artifacts omitted for {screen_reason}: {host}")
                await browser.close()
                return
            await browser.close()
            if guard.incomplete:
                reason = "sensitive resource" if guard.sensitive_resource else "incomplete capture"
                store.errors.append(f"Browser artifacts omitted for {reason}: {host}")
                return
            for name, data, sanitize, safety_note in artifacts:
                store.save_bytes(name, data, source_url=navigation_url,
                                 sanitize=sanitize, safety_note=safety_note)
            if visual_only:
                store.omit_file(f"{prefix}/rendered.html", source_url=navigation_url)
                store.omit_file(f"{prefix}/page.mhtml", source_url=navigation_url)
    except Exception as exc:  # browser runtime and navigation failures are partial evidence
        store.errors.append(f"Chromium capture failed for {host}: {type(exc).__name__}")
    finally:
        if created_client:
            await client.__aexit__(None, None, None)
