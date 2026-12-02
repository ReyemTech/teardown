from __future__ import annotations

import json
import hashlib
import os
import zipfile

import httpx
import pytest

from teardown.evidence import EvidenceStore, timestamp_request
from teardown.diff import diff_results
from teardown.http_client import HttpClient
from teardown.models import HostTeardown
from teardown.network import evidence_network_snapshot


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
