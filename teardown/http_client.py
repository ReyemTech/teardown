"""Polite, bounded async HTTP client and the Fetcher protocol.

Collectors never touch httpx directly — they receive a `Fetcher` so they can be
unit-tested with a fake. The real client enforces concurrency limits, a global
rate limit, timeouts, bounded retries, and an identifying User-Agent. Passive
recon only.
"""

from __future__ import annotations

import asyncio
import hashlib
import ssl
import time
import zlib
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

import httpx

from .models import DnsObservation
from .safety import has_sensitive_query, in_scope, is_sensitive_name, safe_headers, safe_url

USER_AGENT = (
    "TechTeardown/1.0 (+https://github.com/ReyemTech/teardown; passive architecture recon)"
)
DEFAULT_TIMEOUT = 15.0
DEFAULT_RETRIES = 1
DEFAULT_CONCURRENCY = 10
DEFAULT_RATE_PER_SEC = 8.0
DEFAULT_MAX_RESPONSE_BYTES = 8_000_000


def _decode_transfer(raw: bytes, encoding: str, limit: int) -> tuple[bytes, bool]:
    """Decode at most ``limit`` bytes for inspection and collector text."""
    encoding = encoding.strip().lower()
    if not encoding or encoding == "identity":
        return raw[:limit], len(raw) <= limit
    try:
        if encoding in {"gzip", "deflate"}:
            modes = (16 + zlib.MAX_WBITS,) if encoding == "gzip" else (zlib.MAX_WBITS, -zlib.MAX_WBITS)
            for mode in modes:
                try:
                    decoder = zlib.decompressobj(mode)
                    decoded = decoder.decompress(raw, limit + 1)
                    if len(decoded) > limit or decoder.unconsumed_tail:
                        return decoded[:limit], False
                    decoded += decoder.flush(limit + 1 - len(decoded))
                    return decoded[:limit], (len(decoded) <= limit and decoder.eof
                                             and not decoder.unused_data)
                except zlib.error:
                    continue
            return b"", False
    except Exception:
        return b"", False
    return b"", False


@dataclass
class FetchResponse:
    """What collectors receive. Network errors are captured, not raised."""

    url: str                       # requested URL
    final_url: str                 # after redirects
    status: int | None             # None if the request failed outright
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased keys
    text: str = ""
    error: str | None = None       # populated on failure
    status_chain: list[int] = field(default_factory=list)
    tls: dict[str, str] = field(default_factory=dict)
    raw_body_sha256: str | None = None
    source_map_chain: bool = False   # any request URL in the redirect chain was a source map


@dataclass
class BrowserFetchResponse:
    """One bounded, redirect-free browser resource response."""

    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    truncated: bool = False
    error: str | None = None


class Fetcher(Protocol):
    """Injected into collectors. Must never raise for network errors."""

    async def get(self, url: str, **kwargs) -> FetchResponse: ...

    async def request(self, method: str, url: str, **kwargs) -> FetchResponse: ...

    async def resolve_dns(self, host: str) -> DnsObservation: ...


class _RateLimiter:
    """Simple async token-bucket."""

    def __init__(self, rate_per_sec: float) -> None:
        self._interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self) -> None:
        if self._interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait_for = max(0.0, self._next - now)
            self._next = max(now, self._next) + self._interval
        if wait_for > 0:
            await asyncio.sleep(wait_for)


class _BorrowedAsyncTransport(httpx.AsyncBaseTransport):
    """Let an isolated client use a transport owned by the shared client."""

    def __init__(self, transport: httpx.AsyncBaseTransport) -> None:
        self._transport = transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._transport.handle_async_request(request)

    async def aclose(self) -> None:
        pass


class HttpClient:
    """Real Fetcher implementation. Use as an async context manager."""

    def __init__(
        self,
        *,
        concurrency: int = DEFAULT_CONCURRENCY,
        rate_per_sec: float = DEFAULT_RATE_PER_SEC,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        root_domain: str | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
        cache_dir: str | None = None,
        dns_resolver: Any = None,
        evidence_sink: Any = None,
    ) -> None:
        self._sem = asyncio.Semaphore(concurrency)
        self._ripe_sem = asyncio.Semaphore(4)
        self._rl = _RateLimiter(rate_per_sec)
        self._retries = retries
        self._root_domain = root_domain
        self._max_response_bytes = max_response_bytes
        self._dns_resolver = dns_resolver
        self._evidence_sink = evidence_sink
        self._transport = transport
        self._timeout = timeout
        if cache_dir:
            from .cache import ResponseCache
            self._cache = ResponseCache(cache_dir)
        else:
            self._cache = None
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip, deflate"},
            verify=True,
            transport=transport,
        )

    async def __aenter__(self) -> "HttpClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self._client.aclose()

    async def get(self, url: str, **kwargs) -> FetchResponse:
        return await self.request("GET", url, **kwargs)

    async def browser_budget_wait(self) -> None:
        """Share the scanner's global request pace with Chromium navigation."""
        await self._rl.wait()

    async def browser_fetch_one(self, method: str, url: str, *, expected_host: str,
                                headers: dict[str, str] | None = None,
                                max_bytes: int = 4_000_000) -> BrowserFetchResponse:
        """Stream one browser hop through the shared rate and concurrency caps.

        A fresh HTTP client per hop prevents response cookies from being sent on
        later requests. Redirects are returned to the caller for explicit checks.
        """
        parts = urlsplit(url)
        headers = headers or {}
        if (method not in {"GET", "HEAD"} or parts.scheme not in {"http", "https"}
                or parts.hostname != expected_host or parts.username or parts.password
                or has_sensitive_query(url) or any(is_sensitive_name(key) for key in headers)):
            return BrowserFetchResponse(None, error="unsafe browser request")
        # Browser-controlled headers can contain arbitrary values. Forward only
        # content negotiation, while retaining our identifying User-Agent.
        request_headers = {key: value[:512] for key, value in headers.items()
                           if key.lower() in {"accept", "accept-language"}}
        try:
            async with self._sem:
                await self._rl.wait()
                async with httpx.AsyncClient(
                    follow_redirects=False, timeout=self._timeout,
                    headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
                    verify=True, transport=(_BorrowedAsyncTransport(self._transport)
                                            if self._transport is not None else None),
                ) as client:
                    async with client.stream(method, url, headers=request_headers) as response:
                        response_headers = dict(response.headers)
                        if 300 <= response.status_code < 400:
                            return BrowserFetchResponse(response.status_code, response_headers)
                        length = response.headers.get("content-length")
                        if length is not None:
                            try:
                                if int(length) > max_bytes or int(length) < 0:
                                    return BrowserFetchResponse(response.status_code, response_headers,
                                                                truncated=True)
                            except ValueError:
                                return BrowserFetchResponse(response.status_code, response_headers,
                                                            truncated=True)
                        body = bytearray()
                        if response.is_closed:
                            content = response.content
                            if len(content) > max_bytes:
                                return BrowserFetchResponse(response.status_code, response_headers,
                                                            truncated=True)
                            body.extend(content)
                        else:
                            async for chunk in response.aiter_raw():
                                remaining = max_bytes - len(body)
                                body.extend(chunk[:max(remaining, 0)])
                                if len(chunk) > remaining:
                                    return BrowserFetchResponse(response.status_code, response_headers,
                                                                truncated=True)
                        decoded, complete = _decode_transfer(
                            bytes(body), response.headers.get("content-encoding", ""), max_bytes)
                        if not complete:
                            return BrowserFetchResponse(response.status_code, response_headers,
                                                        truncated=True)
                        return BrowserFetchResponse(response.status_code, response_headers,
                                                    body=decoded)
        except Exception as exc:
            return BrowserFetchResponse(None, error=type(exc).__name__)

    async def resolve_dns(self, host: str) -> DnsObservation:
        from .network import resolve_dns
        import dns.asyncresolver

        resolver = self._dns_resolver or dns.asyncresolver.Resolver()
        if self._dns_resolver is None:
            resolver.timeout = 3.0
            resolver.lifetime = 5.0

        class LimitedResolver:
            async def resolve(_self, name: str, record_type: str):
                async with self._sem:
                    await self._rl.wait()
                    return await resolver.resolve(name, record_type)

        return await resolve_dns(host, LimitedResolver())

    async def resolve_evidence_dns(self, host: str) -> dict[str, list[str]]:
        """Bounded public DNS snapshot using the same rate and concurrency caps."""
        import dns.asyncresolver
        import dns.reversename

        resolver = self._dns_resolver or dns.asyncresolver.Resolver()
        if self._dns_resolver is None:
            resolver.timeout = 3.0
            resolver.lifetime = 5.0
        records: dict[str, list[str]] = {}
        queries = [(host, value, value) for value in
                   ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "CAA")]
        queries.append((f"_dmarc.{host}", "TXT", "DMARC"))
        for name, kind, label in queries:
            try:
                async with self._sem:
                    await self._rl.wait()
                    answers = await resolver.resolve(name, kind)
                records[label] = sorted(str(item)[:1000] for item in answers)[:20]
            except Exception as exc:
                records[label] = []
                if type(exc).__name__ not in {"NoAnswer", "NXDOMAIN"}:
                    records.setdefault("errors", []).append(f"{label}: {type(exc).__name__}")
        records["resolver"] = [str(value) for value in getattr(resolver, "nameservers", [])][:8]
        for address in (records.get("A", []) + records.get("AAAA", []))[:8]:
            try:
                reverse = str(dns.reversename.from_address(address))
                async with self._sem:
                    await self._rl.wait()
                    answers = await resolver.resolve(reverse, "PTR")
                records[f"PTR:{address}"] = [str(item) for item in answers][:4]
            except Exception:
                records[f"PTR:{address}"] = []
        return records

    async def request(self, method: str, url: str, **kwargs) -> FetchResponse:
        same_host_redirects = bool(kwargs.pop("same_host_redirects", False))
        requested_cookie_free = bool(kwargs.pop("cookie_free", False))
        cookie_free = self._evidence_sink is not None or requested_cookie_free
        requested_host = urlsplit(url).hostname
        if cookie_free:
            headers = kwargs.get("headers") or {}
            try:
                sensitive_headers = any(is_sensitive_name(str(key)) for key in headers)
            except TypeError:
                sensitive_headers = True
            if sensitive_headers or kwargs.get("cookies") or kwargs.get("auth") is not None:
                return FetchResponse(url=safe_url(url) or "", final_url=safe_url(url) or "",
                                     status=None, error="credential-bearing request blocked")

        def allowed(candidate: str, *, external: bool = False) -> bool:
            parts = urlsplit(candidate)
            if parts.scheme not in ("http", "https") or parts.username or parts.password:
                return False
            if same_host_redirects and (parts.hostname != requested_host or
                                        has_sensitive_query(candidate)):
                return False
            if external:
                if parts.scheme != "https" or parts.hostname != requested_host:
                    return False
                if parts.hostname == "stat.ripe.net":
                    return parts.path in {
                        "/data/network-info/data.json", "/data/as-overview/data.json",
                        "/data/whois/data.json", "/data/maxmind-geo-lite/data.json"}
                if parts.hostname == "api.ipify.org":
                    return parts.path == "/" and parts.query == "format=json"
                if parts.hostname == "rdap.verisign.com":
                    return parts.path.startswith(("/com/v1/domain/", "/net/v1/domain/"))
                return parts.hostname in {"crt.sh", "api.certspotter.com", "web.archive.org"}
            return self._root_domain is None or in_scope(candidate, self._root_domain)

        external = requested_host in {"crt.sh", "api.certspotter.com", "web.archive.org",
                                      "stat.ripe.net", "api.ipify.org", "rdap.verisign.com"}
        if not allowed(url, external=external):
            return FetchResponse(url=safe_url(url) or "", final_url=safe_url(url) or "",
                                 status=None, error="out-of-scope request blocked")
        if method.upper() == "GET" and self._cache is not None and self._evidence_sink is None:
            hit = self._cache.get(url)
            if hit is not None:
                return hit
        last_err: str | None = None
        for attempt in range(self._retries + 1):
            current = url
            chain: list[int] = []
            source_map_chain = False
            try:
                for _ in range(6):
                    async with AsyncExitStack() as slots:
                        await slots.enter_async_context(self._sem)
                        if urlsplit(current).hostname == "stat.ripe.net":
                            await slots.enter_async_context(self._ripe_sem)
                        await self._rl.wait()
                        client = self._client
                        if cookie_free:
                            client = await slots.enter_async_context(httpx.AsyncClient(
                                follow_redirects=False, timeout=self._timeout,
                                headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip, deflate"},
                                verify=True, transport=(_BorrowedAsyncTransport(self._transport)
                                                        if self._transport is not None else None),
                            ))
                        async with client.stream(method, current, **kwargs) as resp:
                            body = bytearray()
                            truncated = False
                            if resp.is_closed:
                                # MockTransport can supply an already-consumed response.
                                content = resp.content
                                body.extend(content[:self._max_response_bytes])
                                truncated = len(content) > self._max_response_bytes
                            else:
                                async for chunk in resp.aiter_raw():
                                    room = self._max_response_bytes - len(body)
                                    body.extend(chunk[:max(room, 0)])
                                    if len(chunk) > room:
                                        truncated = True
                                        break
                            raw = bytes(body)
                            decoded, decoded_complete = _decode_transfer(
                                raw, resp.headers.get("content-encoding", ""),
                                self._max_response_bytes,
                            )
                            inspection_complete = not truncated and decoded_complete
                            source_map_chain = (source_map_chain or
                                                urlsplit(str(resp.url)).path.lower().endswith(".map"))
                            if self._evidence_sink is not None:
                                if urlsplit(str(resp.url)).hostname != requested_host:
                                    self._evidence_sink.record_omission(
                                        str(resp.url), method.upper(), resp.status_code,
                                        "omitted-cross-host",
                                    )
                                else:
                                    self._evidence_sink.record_http(
                                        str(resp.url), method.upper(), resp.status_code,
                                        dict(resp.headers), raw, truncated=truncated,
                                        inspected_body=decoded if inspection_complete else None,
                                        inspection_complete=inspection_complete,
                                        request_headers=dict(resp.request.headers),
                                        source_map_chain=source_map_chain,
                                    )
                            if resp.is_redirect and "location" in resp.headers:
                                chain.append(resp.status_code)
                                destination = urljoin(current, resp.headers["location"])
                                if not allowed(destination, external=external):
                                    return FetchResponse(url=safe_url(url) or "",
                                                         final_url=safe_url(current) or "",
                                                         status=None, error="out-of-scope redirect blocked")
                                current = destination
                                if resp.status_code == 303:
                                    method = "GET"
                                    kwargs.pop("json", None)
                                continue
                            tls: dict[str, str] = {}
                            stream = resp.extensions.get("network_stream")
                            ssl_object = stream.get_extra_info("ssl_object") if stream else None
                            if ssl_object:
                                tls["version"] = ssl_object.version() or ""
                                cipher = ssl_object.cipher()
                                if cipher:
                                    tls["cipher"] = cipher[0]
                                cert = ssl_object.getpeercert() or {}
                                cert_der = ssl_object.getpeercert(binary_form=True)
                                if cert_der:
                                    tls["leaf_sha256"] = hashlib.sha256(cert_der).hexdigest()
                                    tls["leaf_pem"] = ssl.DER_cert_to_PEM_cert(cert_der)
                                chain_reader = (getattr(ssl_object, "get_verified_chain", None)
                                                or getattr(getattr(ssl_object, "_sslobj", None),
                                                           "get_verified_chain", None))
                                if chain_reader:
                                    try:
                                        certs = chain_reader()[:10]
                                        pem_chain = []
                                        for item in certs:
                                            raw_cert = item if isinstance(item, bytes) else item.public_bytes()
                                            if isinstance(raw_cert, str) and "BEGIN CERTIFICATE" in raw_cert:
                                                pem_chain.append(raw_cert)
                                            elif isinstance(raw_cert, bytes) and b"BEGIN CERTIFICATE" in raw_cert:
                                                pem_chain.append(raw_cert.decode("ascii"))
                                            elif isinstance(raw_cert, bytes):
                                                pem_chain.append(ssl.DER_cert_to_PEM_cert(raw_cert))
                                        if pem_chain:
                                            tls["verified_chain_pem"] = "\n".join(pem_chain)
                                            tls["verified_chain_count"] = str(len(pem_chain))
                                    except Exception:
                                        pass
                                if cert.get("notAfter"):
                                    tls["not_after"] = cert["notAfter"]
                                for part in cert.get("subject", ()):
                                    for key, value in part:
                                        if key == "commonName":
                                            tls["common_name"] = value
                                for part in cert.get("issuer", ()):
                                    for key, value in part:
                                        if key == "commonName":
                                            tls["issuer_common_name"] = value
                            result = FetchResponse(
                                url=safe_url(url) or "", final_url=safe_url(str(resp.url)) or "",
                                status=resp.status_code,
                                headers=safe_headers({k.lower(): v for k, v in resp.headers.items()}),
                                text=decoded.decode(resp.encoding or "utf-8", errors="replace"),
                                error=(f"response body truncated at {self._max_response_bytes} bytes"
                                       if truncated else
                                       "response body decoding failed or exceeded limit"
                                       if not decoded_complete else None),
                                status_chain=chain + [resp.status_code],
                                tls=tls,
                                source_map_chain=source_map_chain,
                            )
                            if method.upper() == "GET" and self._cache is not None and self._evidence_sink is None:
                                self._cache.put(url, result)
                            return result
                return FetchResponse(url=safe_url(url) or "", final_url=safe_url(current) or "",
                                     status=None, error="redirect limit exceeded")
            except Exception as exc:  # noqa: BLE001 - never raise to collectors
                last_err = type(exc).__name__
            if attempt < self._retries:
                await asyncio.sleep(0.5 * (attempt + 1))
        return FetchResponse(
            url=safe_url(url) or "", final_url=safe_url(url) or "", status=None, error=last_err
        )
