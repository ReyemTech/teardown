from __future__ import annotations

import json
import hashlib
import gzip
import os
import zipfile

import httpx
import pytest

from teardown.evidence import EvidenceStore, timestamp_request
from teardown.evidence_capture import _allowed, capture_host
from teardown.evidence_browser import browser_request_allowed
from teardown.evidence_extract import extract_page
from teardown.diff import diff_results
from teardown.http_client import HttpClient
from teardown.models import HostTeardown
from teardown.network import evidence_network_snapshot
from teardown.safety import safe_url


def test_store_records_hashes_and_omits_sensitive_body(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "text/html", "set-cookie": "sid=private"},
                      b"<html>public</html>")
    store.record_http("https://example.com/secret", "GET", 200,
                      {"content-type": "text/plain"}, b"api_key=supersecret")
    info = store.finalize()
    manifest = json.loads((store.root / "manifest.json").read_text())
    assert len(manifest["responses"]) == 2
    assert manifest["responses"][0]["raw_sha256"]
    assert manifest["responses"][1]["body_state"] == "omitted-sensitive"
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert b"supersecret" not in b"".join(archive.read(name) for name in archive.namelist())
        assert archive.testzip() is None
        for item in manifest["files"]:
            if item["state"] == "stored":
                assert hashlib.sha256(archive.read(item["path"])).hexdigest() == item["sha256"]
    from warcio.archiveiterator import ArchiveIterator
    with (store.root / "responses.warc").open("rb") as stream:
        records = list(ArchiveIterator(stream))
    assert [record.rec_type for record in records] == ["request", "response", "request", "response"]
    assert info.manifest_sha256


def test_store_budget_marks_omissions(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    store.save_bytes("page.html", b"x" * 1_000_001, source_url="https://example.com/")
    info = store.finalize()
    assert info.omitted_count >= 1
    assert not (store.root / "page.html").exists()
    assert (store.root / "bundle.zip").stat().st_size <= store.max_bytes


def test_warc_survives_payload_budget_and_counts_omission_once(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "application/octet-stream"}, os.urandom(950_000))
    info = store.finalize()
    assert (store.root / "responses.warc").exists()
    assert info.omitted_count == 1
    assert store.responses[0]["body_state"] == "omitted-budget"
    assert (store.root / "bundle.zip").stat().st_size <= store.max_bytes


def test_timestamp_request_contains_only_manifest_digest():
    digest = "ab" * 32
    query = timestamp_request(digest)
    assert query.startswith(bytes.fromhex("3039020101"))
    assert query.count(bytes.fromhex(digest)) == 1
    assert len(query) == 59


def test_warc_request_keeps_safe_query_and_omits_secret_query(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    store.record_http("https://example.com/?page=2&token=privatevalue", "GET", 200,
                      {"content-type": "text/plain"}, b"public")
    store.finalize()
    warc = (store.root / "responses.warc").read_bytes()
    assert b"GET /?page=2&token=%5BREDACTED%5D HTTP/1.1" in warc
    assert b"privatevalue" not in warc


def test_oauth_links_are_redacted_and_excluded_from_identifiers():
    oauth = "https://example.com/callback?code=secretcode123&state=statevalue123"
    assert "secretcode123" not in safe_url(oauth)
    assert not _allowed(oauth, "example.com")
    assert not _allowed("https://example.com/#access_token=fragmentsecret", "example.com")
    extracted = extract_page(
        '<a href="/callback?code=secretcode123&state=statevalue123">Login</a>'
        '<a href="/about">About</a>'
        '<img src="/image.png?ticket=private-ticket">',
        "https://example.com/",
    )
    encoded = json.dumps(extracted)
    assert "secretcode123" not in encoded
    assert "statevalue123" not in encoded
    assert "private-ticket" not in encoded
    assert extracted["links"] == ["https://example.com/about"]


def test_browser_request_guard_rejects_credentials():
    host = "example.com"
    assert browser_request_allowed("https://example.com/", "GET", {}, host)
    assert not browser_request_allowed("https://example.com/?code=private", "GET", {}, host)
    assert not browser_request_allowed("https://example.com/#access_token=private", "GET", {}, host)
    assert not browser_request_allowed("https://example.com/", "GET", {"Cookie": "sid=private"}, host)
    assert not browser_request_allowed("https://example.com/", "GET", {"Authorization": "Bearer private"}, host)
    assert not browser_request_allowed("https://example.com/", "GET", {"X-Auth-Token": "privatecredential"}, host)
    assert not browser_request_allowed("https://example.com/", "GET", {"X-Session-ID": "privatecredential"}, host)
    assert not browser_request_allowed("https://example.com/", "GET", {}, host,
                                       cookies_present=True)


@pytest.mark.asyncio
async def test_http_capture_records_redirect_hops_and_bypasses_cache(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")

    def handler(request):
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/home", "set-cookie": "sid=private"})
        return httpx.Response(200, text="<title>Home</title>")

    async with HttpClient(root_domain="example.com", retries=0,
                          cache_dir=str(tmp_path / "cache"), evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.get("https://example.com/")
    assert response.status == 200
    assert [entry["status"] for entry in store.responses] == [302, 200]
    assert "private" not in json.dumps(store.responses)
    assert not (tmp_path / "cache" / "2026").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("html,expected_state", [
    (b"<html>safe page</html>", "stored"),
    (b"<html>api_key=supersecretvalue</html>", "omitted-sensitive"),
])
async def test_gzip_response_is_inspected_before_raw_storage(tmp_path, html,
                                                             expected_state):
    compressed = gzip.compress(html)

    class Bytes(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield compressed

        async def aclose(self):
            pass

    def handler(request):
        assert request.headers["accept-encoding"] == "gzip, deflate"
        return httpx.Response(200, headers={"content-type": "text/html",
                                            "content-encoding": "gzip"}, stream=Bytes())

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.get("https://example.com/")
    assert response.text == html.decode()
    assert store.responses[0]["body_state"] == expected_state
    assert store.responses[0]["raw_sha256"] == hashlib.sha256(compressed).hexdigest()
    assert store.responses[0]["inspection_complete"] is True
    store.finalize()
    warc = (store.root / "responses.warc").read_bytes()
    assert (compressed in warc) == (expected_state == "stored")


@pytest.mark.asyncio
async def test_unexpected_brotli_is_omitted_without_decoding(tmp_path):
    class Bytes(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"uninspected compressed bytes"

        async def aclose(self):
            pass

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(lambda request: httpx.Response(
                              200, headers={"content-encoding": "br"}, stream=Bytes()))) as client:
        result = await client.get("https://example.com/")
    assert result.error
    assert store.responses[0]["body_state"] == "omitted-uninspected"
    assert store.responses[0]["stored_size"] == 0


@pytest.mark.asyncio
async def test_gzip_expansion_over_limit_is_omitted(tmp_path):
    compressed = gzip.compress(b"A" * 2_000_000)

    class Bytes(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield compressed

        async def aclose(self):
            pass

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          max_response_bytes=4096,
                          transport=httpx.MockTransport(lambda request: httpx.Response(
                              200, headers={"content-encoding": "gzip"}, stream=Bytes()))) as client:
        result = await client.get("https://example.com/")
    assert len(result.text) <= 4096
    assert result.error
    assert store.responses[0]["body_state"] == "omitted-uninspected"
    assert store.responses[0]["stored_size"] == 0


@pytest.mark.asyncio
async def test_invalid_encoded_body_is_explicitly_omitted(tmp_path):
    class Bytes(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"not gzip"

        async def aclose(self):
            pass

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(lambda request: httpx.Response(
                              200, headers={"content-encoding": "gzip"}, stream=Bytes()))) as client:
        result = await client.get("https://example.com/")
    assert result.error
    assert store.responses[0]["body_state"] == "omitted-uninspected"
    assert store.responses[0]["stored_size"] == 0


def test_diff_ignores_bundle_location_but_compares_content_hash():
    def result(path, content):
        return {"root_domain": "example.com", "hosts": [{"host": "example.com",
                "evidence": {"capture_mode": "browser", "manifest_sha256": path,
                             "bundle_path": path, "content_sha256": content,
                             "dns_sha256": "dns", "certificate_sha256": "cert"}}]}
    assert diff_results(result("a", "same"), result("b", "same"))["changed_hosts"] == []
    changed = diff_results(result("a", "one"), result("b", "two"))["changed_hosts"]
    assert changed[0]["changes"][0]["path"] == "evidence.content_sha256"


@pytest.mark.asyncio
async def test_network_snapshot_rdap_ct_and_opt_in_egress():
    from teardown.http_client import FetchResponse

    class Fetcher:
        def __init__(self):
            self.urls = []

        async def get(self, url):
            self.urls.append(url)
            if "rdap.verisign.com" in url:
                body = '{"ldhName":"EXAMPLE.COM","status":["active"],"events":[],"nameservers":[]}'
            elif "api.ipify.org" in url:
                body = '{"ip":"8.8.8.8"}'
            else:
                body = "[]"
            return FetchResponse(url=url, final_url=url, status=200, text=body)

        async def resolve_evidence_dns(self, host):
            return {"A": ["8.8.8.8"], "resolver": ["1.1.1.1"]}

    fetcher = Fetcher()
    snapshot = await evidence_network_snapshot(HostTeardown(target="https://example.com",
                                                              host="example.com"), fetcher,
                                               egress_ip=True, include_ct=True)
    assert snapshot["rdap"]["state"] == "observed"
    assert snapshot["ct"]["crt.sh"]["state"] == "observed"
    assert snapshot["egress_ip"]["address"] == "8.8.8.8"
    assert len(fetcher.urls) == 4


@pytest.mark.asyncio
async def test_evidence_external_hosts_are_narrowly_allowlisted():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"ip": "8.8.8.8"})

    async with HttpClient(root_domain="example.com", retries=0,
                          transport=httpx.MockTransport(handler)) as client:
        good = await client.get("https://api.ipify.org/?format=json")
        bad = await client.get("https://api.ipify.org/?token=secret")
        rdap = await client.get("https://rdap.verisign.com/com/v1/domain/example.com")
    assert good.status == 200
    assert bad.status is None
    assert rdap.status == 200
    assert len(seen) == 2


@pytest.mark.asyncio
async def test_linked_page_crawl_honors_robots_disallow(tmp_path):
    from teardown.http_client import FetchResponse

    class Fetcher:
        def __init__(self):
            self.calls = []

        async def get(self, url, **kwargs):
            self.calls.append(url)
            text = {
                "https://example.com/robots.txt": "User-agent: *\nDisallow: /private\n",
                "https://example.com/": '<a href="/private">Private</a><a href="/about">About</a>',
                "https://example.com/about": "<h1>About</h1>",
            }.get(url)
            return FetchResponse(url=url, final_url=url, status=200 if text is not None else None,
                                 headers={"content-type": "text/html"}, text=text or "")

    fetcher = Fetcher()
    store = EvidenceStore(tmp_path / "evidence")
    crawl = await capture_host("https://example.com/", fetcher, store, browser=False)
    assert crawl["robots_state"] == "observed"
    assert "https://example.com/private" not in fetcher.calls
    assert "https://example.com/about" in fetcher.calls
    assert fetcher.calls[0] == "https://example.com/robots.txt"
    assert json.loads((store.root / "hosts/example.com/crawl.json").read_text())["robots_state"] == "observed"


@pytest.mark.asyncio
async def test_evidence_request_keeps_liveness_but_omits_cross_host_response(tmp_path):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.host == "example.com":
            return httpx.Response(302, headers={"location": "https://www.example.com/page"})
        return httpx.Response(200, text="www content")

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.get("https://example.com/about")
    assert response.status == 200
    assert response.final_url == "https://www.example.com/page"
    assert seen == ["https://example.com/about", "https://www.example.com/page"]
    assert [item["body_state"] for item in store.responses] == ["stored", "omitted-cross-host"]
    store.finalize()
    assert b"www content" not in (store.root / "responses.warc").read_bytes()


@pytest.mark.asyncio
async def test_explicit_same_host_crawl_request_blocks_redirect(tmp_path):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://www.example.com/page"})

    async with HttpClient(root_domain="example.com", retries=0,
                          evidence_sink=EvidenceStore(tmp_path / "evidence"),
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.get("https://example.com/about", same_host_redirects=True)
    assert response.status is None
    assert response.error == "out-of-scope redirect blocked"
    assert seen == ["https://example.com/about"]


@pytest.mark.asyncio
async def test_http_client_rejects_url_credentials():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, text="unexpected")

    async with HttpClient(root_domain="example.com", retries=0,
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.get("https://user:password@example.com/")
    assert response.status is None
    assert seen == []


@pytest.mark.asyncio
async def test_graphql_post_is_omitted_from_warc(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")

    def handler(request):
        assert request.method == "POST"
        return httpx.Response(200, json={"data": {"__schema": {"queryType": {"name": "Query"}}}})

    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.request("POST", "https://example.com/graphql",
                                        json={"query": "{__schema{queryType{name}}}"})
    assert response.status == 200
    assert "__schema" in response.text
    assert store.responses[0]["body_state"] == "omitted-non-get-head"
    store.finalize()
    assert not (store.root / "responses.warc").exists()
