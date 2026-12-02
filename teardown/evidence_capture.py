"""Small same-host document and asset crawl through the shared Fetcher."""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urljoin, urlsplit

from .evidence import EvidenceStore, contains_secret
from .evidence_browser import capture_browser
from .evidence_extract import extract_page
from .http_client import Fetcher, FetchResponse
from .safety import safe_url

_PRIORITY = ("about", "pricing", "terms", "privacy", "contact")
_STATIC_PATHS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/favicon.ico")


def _allowed(url: str, host: str) -> bool:
    parsed = urlsplit(url)
    return (parsed.scheme in {"http", "https"} and parsed.hostname == host
            and len(url) <= 2048 and safe_url(url) == url
            and not parsed.username and not parsed.password)


async def capture_host(url: str, fetcher: Fetcher, store: EvidenceStore,
                       *, depth: int = 1, max_pages: int = 5,
                       max_assets: int = 30, browser: bool = True,
                       initial_response: FetchResponse | None = None) -> dict:
    host = urlsplit(url).hostname or ""
    queue = [(url, 0)]
    seen: set[str] = set()
    assets: set[str] = set()
    pages: list[dict] = []
    while queue and len(pages) < max_pages:
        page_url, level = queue.pop(0)
        if page_url in seen or not _allowed(page_url, host):
            continue
        seen.add(page_url)
        response = initial_response if page_url == url and initial_response is not None else await fetcher.get(page_url)
        if response.status != 200 or "html" not in response.headers.get("content-type", "text/html"):
            continue
        prefix = f"hosts/{host}/pages/{len(pages):02d}-{hashlib.sha256(page_url.encode()).hexdigest()[:8]}"
        html = response.text.encode("utf-8")
        if contains_secret(html):
            store.errors.append(f"HTML omitted for sensitive content: {safe_url(page_url)}")
            continue
        store.save_bytes(f"{prefix}/server.html", html, source_url=page_url)
        extracted = extract_page(response.text, page_url)
        store.save_bytes(f"{prefix}/identifiers.json", json.dumps(extracted, indent=2).encode(),
                         source_url=page_url)
        pages.append({"url": safe_url(page_url), "content_sha256": hashlib.sha256(html).hexdigest(),
                      "path": f"{prefix}/server.html"})
        if browser:
            await capture_browser(page_url, store, prefix,
                                  pace=getattr(fetcher, "browser_budget_wait", None))
        for raw in extracted["assets"]:
            candidate = urljoin(page_url, raw)
            if _allowed(candidate, host):
                assets.add(candidate)
        if level < depth:
            candidates = [urljoin(page_url, link) for link in extracted["links"]]
            candidates = [candidate for candidate in candidates if _allowed(candidate, host)
                          and candidate not in seen and candidate not in {item[0] for item in queue}]
            candidates.sort(key=lambda candidate: next(
                (i for i, word in enumerate(_PRIORITY) if word in urlsplit(candidate).path.lower()),
                len(_PRIORITY)))
            queue.extend((candidate, level + 1) for candidate in candidates[:max_pages])
    for path in _STATIC_PATHS:
        assets.add(f"{urlsplit(url).scheme}://{host}{path}")
    for asset_url in sorted(assets)[:max_assets]:
        if store.used_bytes >= store.max_bytes:
            break
        response = await fetcher.get(asset_url)
        if response.status != 200:
            continue
        # The HTTP client retains raw transfer bytes in WARC. A text copy is
        # useful for inspection; binary assets live in WARC and browser MHTML.
        content_type = response.headers.get("content-type", "")
        if content_type.startswith("text/") or "json" in content_type or "javascript" in content_type:
            filename = hashlib.sha256(asset_url.encode()).hexdigest()[:16]
            store.save_bytes(f"hosts/{host}/assets/{filename}.txt",
                             response.text.encode(), source_url=asset_url)
    return {"host": host, "pages": pages, "asset_count": min(len(assets), max_assets)}
