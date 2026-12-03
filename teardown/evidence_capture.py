"""Small same-host document and asset crawl through the shared Fetcher."""

from __future__ import annotations

import hashlib
import json
from urllib.robotparser import RobotFileParser
from urllib.parse import urljoin, urlsplit

from .evidence import EvidenceStore, contains_secret
from .evidence_browser import capture_browser
from .evidence_extract import extract_page
from .http_client import Fetcher, FetchResponse, HttpClient, USER_AGENT
from .safety import has_sensitive_query, safe_url

_PRIORITY = ("about", "pricing", "terms", "privacy", "contact")
_STATIC_PATHS = ("/sitemap.xml", "/.well-known/security.txt", "/favicon.ico")


def _allowed(url: str, host: str) -> bool:
    parsed = urlsplit(url)
    return (parsed.scheme in {"http", "https"} and parsed.hostname == host
            and len(url) <= 2048 and not has_sensitive_query(url) and safe_url(url) == url
            and not parsed.username and not parsed.password)


async def capture_host(url: str, fetcher: Fetcher, store: EvidenceStore,
                       *, depth: int = 1, max_pages: int = 5,
                       max_assets: int = 30, browser: bool = True,
                       initial_response: FetchResponse | None = None) -> dict:
    host = urlsplit(url).hostname or ""
    origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    robots_url = origin + "/robots.txt"
    robots_response = await fetcher.get(robots_url, same_host_redirects=True,
                                        cookie_free=True)
    robots = None
    robots_state = (f"HTTP {robots_response.status}" if robots_response.status is not None
                    else robots_response.error or "unavailable")
    if robots_response.status == 200 and urlsplit(robots_response.final_url).hostname != host:
        robots_state = "unavailable: cross-host redirect"
    if robots_response.status == 200 and urlsplit(robots_response.final_url).hostname == host:
        robots = RobotFileParser()
        robots.parse(robots_response.text[:100_000].splitlines()[:1000])
        robots_state = "observed"
        store.save_bytes(f"hosts/{host}/robots.txt", robots_response.text[:100_000].encode(),
                         source_url=robots_url)

    def permitted(candidate: str) -> bool:
        return robots is None or robots.can_fetch(USER_AGENT, candidate)

    queue = [(url, 0)]
    seen: set[str] = set()
    assets: set[str] = set()
    pages: list[dict] = []
    examined_pages = 0
    browser_attempts = 0
    while queue and examined_pages < max_pages:
        page_url, level = queue.pop(0)
        if page_url in seen or not _allowed(page_url, host) or (level > 0 and not permitted(page_url)):
            continue
        seen.add(page_url)
        response = (initial_response if page_url == url and initial_response is not None
                    else await fetcher.get(page_url, same_host_redirects=True,
                                           cookie_free=True))
        effective_url = response.final_url
        if (response.status != 200 or not _allowed(effective_url, host) or
                "html" not in response.headers.get("content-type", "text/html")):
            continue
        seen.add(effective_url)
        page_index = examined_pages
        examined_pages += 1
        prefix = f"hosts/{host}/pages/{page_index:02d}-{hashlib.sha256(effective_url.encode()).hexdigest()[:8]}"
        html = response.text.encode("utf-8")
        if contains_secret(html):
            store.errors.append(f"HTML omitted for sensitive content: {safe_url(effective_url)}")
            if browser:
                browser_attempts += 1
                await capture_browser(effective_url, store, prefix, visual_only=True,
                                      fetcher=fetcher if isinstance(fetcher, HttpClient) else None)
            continue
        store.save_bytes(f"{prefix}/server.html", html, source_url=effective_url)
        extracted = extract_page(response.text, effective_url)
        store.save_bytes(f"{prefix}/identifiers.json", json.dumps(extracted, indent=2).encode(),
                         source_url=effective_url)
        pages.append({"url": safe_url(effective_url), "content_sha256": hashlib.sha256(html).hexdigest(),
                      "path": f"{prefix}/server.html"})
        if browser:
            browser_attempts += 1
            await capture_browser(effective_url, store, prefix,
                                  fetcher=fetcher if isinstance(fetcher, HttpClient) else None)
        for raw in extracted["assets"]:
            candidate = urljoin(effective_url, raw)
            if _allowed(candidate, host) and permitted(candidate):
                assets.add(candidate)
        if level < depth:
            candidates = [urljoin(effective_url, link) for link in extracted["links"]]
            candidates = [candidate for candidate in candidates if _allowed(candidate, host)
                          and permitted(candidate)
                          and candidate not in seen and candidate not in {item[0] for item in queue}]
            candidates.sort(key=lambda candidate: next(
                (i for i, word in enumerate(_PRIORITY) if word in urlsplit(candidate).path.lower()),
                len(_PRIORITY)))
            queue.extend((candidate, level + 1) for candidate in candidates[:max_pages])
    for path in _STATIC_PATHS:
        assets.add(origin + path)
    for asset_url in sorted(assets)[:max_assets]:
        if not permitted(asset_url):
            continue
        if store.used_bytes >= store.max_bytes:
            break
        response = await fetcher.get(asset_url, same_host_redirects=True,
                                     cookie_free=True)
        if response.status != 200 or not _allowed(response.final_url, host):
            continue
        if not store.include_source_maps and response.source_map_chain:
            continue
        # The HTTP client retains raw transfer bytes in WARC. A text copy is
        # useful for inspection; binary assets live in WARC and browser MHTML.
        content_type = response.headers.get("content-type", "")
        if content_type.startswith("text/") or "json" in content_type or "javascript" in content_type:
            filename = hashlib.sha256(asset_url.encode()).hexdigest()[:16]
            source_url = (asset_url if urlsplit(asset_url).path.lower().endswith(".map")
                          else response.final_url)
            store.save_bytes(f"hosts/{host}/assets/{filename}.txt",
                             response.text.encode(), source_url=source_url)
    crawl = {"host": host, "pages": pages, "asset_count": min(len(assets), max_assets),
             "robots_state": robots_state}
    store.save_bytes(f"hosts/{host}/crawl.json", json.dumps(crawl, indent=2).encode())
    store.note_visual_capture(host, attempted=bool(browser_attempts), enabled=browser)
    return crawl
