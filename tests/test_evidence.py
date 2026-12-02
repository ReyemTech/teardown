from __future__ import annotations

import json
import hashlib
import zipfile

import httpx
import pytest

from teardown.evidence import EvidenceStore
from teardown.diff import diff_results
from teardown.http_client import HttpClient


def test_store_records_hashes_and_omits_sensitive_body(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=100_000)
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
    store = EvidenceStore(tmp_path / "evidence", max_bytes=16)
    store.save_bytes("page.html", b"x" * 17, source_url="https://example.com/")
    info = store.finalize()
    assert info.omitted_count >= 1
    assert not (store.root / "page.html").exists()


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
