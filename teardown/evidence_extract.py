"""Bounded public identifiers from saved page text."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .safety import has_sensitive_query, safe_text, safe_url


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.skip = 0
        self.text: list[str] = []
        self.links: list[str] = []
        self.assets: list[str] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag in {"script", "style", "noscript"}:
            self.skip += 1
        if tag == "base" and self.base_href is None and "href" in values:
            self.base_href = values["href"] or ""
        if tag == "a" and values.get("href"):
            self.links.append(values["href"] or "")
        for key in ("src", "href"):
            value = values.get(key)
            if value and tag in {"script", "link", "img", "source", "video", "audio"}:
                self.assets.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript"}:
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data: str) -> None:
        if not self.skip and data.strip():
            self.text.append(data.strip())


def extract_page(html: str, url: str) -> dict:
    parser = _Page()
    parser.feed(html[:2_000_000])
    base_url = url
    if parser.base_href is not None:
        try:
            candidate = urljoin(url, parser.base_href)
            parts = urlsplit(candidate)
            if (parts.scheme in {"http", "https"} and parts.hostname == urlsplit(url).hostname
                    and not parts.username and not parts.password
                    and not has_sensitive_query(candidate) and len(candidate) <= 2048
                    and safe_url(candidate) == candidate):
                base_url = candidate
        except ValueError:
            pass
    text = " ".join(parser.text)[:100_000]
    patterns = {
        "emails": r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "phones": r"(?<!\d)\+?\d[\d ().-]{7,}\d(?!\d)",
        "analytics_ids": r"\b(?:G-[A-Z0-9]{6,}|GTM-[A-Z0-9]{5,}|UA-\d+-\d+|AW-\d{6,}|fbq\(['\"]init['\"],\s*['\"]\d{5,})\b",
        "crypto_addresses": r"\b(?:bc1[ac-hj-np-z02-9]{25,62}|0x[a-fA-F0-9]{40})\b",
    }
    identifiers = {name: sorted(set(re.findall(pattern, text if name != "analytics_ids" else html,
                                              flags=re.IGNORECASE)))[:30]
                   for name, pattern in patterns.items()}
    def public_links(values: list[str], limit: int) -> list[str]:
        result = []
        for raw in values[:limit]:
            try:
                candidate = urljoin(base_url, raw)
                parts = urlsplit(candidate)
            except ValueError:
                continue
            if (parts.scheme not in {"http", "https"} or parts.username or parts.password or
                    has_sensitive_query(candidate) or len(candidate) > 2048):
                continue
            clean = safe_url(candidate)
            if clean:
                result.append(clean)
        return result

    links = public_links(parser.links, 100)
    assets = public_links(parser.assets, 150)
    social = [link for link in links
              if urlsplit(link).hostname in
              {"linkedin.com", "www.linkedin.com", "facebook.com", "www.facebook.com",
               "instagram.com", "www.instagram.com", "x.com", "twitter.com"}]
    identifiers["social_links"] = sorted(set(filter(None, social)))[:30]
    return {"source_url": safe_url(url), "visible_text": safe_text(text),
            "identifiers": identifiers, "links": links, "assets": assets}
