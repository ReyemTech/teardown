from __future__ import annotations

import json
import asyncio
import time
import hashlib
import gzip
import base64
import sys
from io import StringIO
from types import SimpleNamespace
import zipfile

import httpx
import pytest

from teardown.evidence import EvidenceStore, contains_secret, contains_visual_secret, timestamp_request
from teardown.evidence_capture import _allowed, capture_host
from teardown.evidence_browser import (BrowserRequestGuard, browser_request_allowed,
                                       capture_browser, resolve_browser_navigation,
                                       _has_populated_browser_input, _unsafe_browser_frames)
from teardown.evidence_extract import extract_page
from teardown.diff import diff_results
from teardown.http_client import HttpClient
from teardown.models import HostTeardown, ScanResult
from teardown.network import evidence_network_snapshot
from teardown.render import render_markdown
from teardown.safety import safe_url
from teardown.terminal import CliReporter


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


def test_visual_capture_status_distinguishes_sensitive_and_unavailable(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    store.errors.append("Browser artifacts omitted for sensitive frame: example.com")
    store.note_visual_capture("example.com", attempted=True, enabled=True)
    assert store.visual_captures["example.com"]["state"] == "withheld-sensitive"

    store.errors.append("Chromium capture failed for other.example: RuntimeError")
    store.note_visual_capture("other.example", attempted=True, enabled=True)
    assert store.visual_captures["other.example"]["state"] == "failed"

    store.errors.append("Browser artifacts omitted for WebSocket routing unavailable: offline.example")
    store.note_visual_capture("offline.example", attempted=True, enabled=True)
    assert store.visual_captures["offline.example"]["state"] == "unavailable"
    assert "WebSocket routing unavailable" in store.visual_captures["offline.example"]["reason"]

    store.errors.append("Visual files removed to fit ZIP byte budget: budget.example")
    store.note_visual_capture("budget.example", attempted=True, enabled=True)
    assert store.visual_captures["budget.example"]["state"] == "omitted-budget"


@pytest.mark.parametrize("issue", [
    "Browser artifacts omitted for sensitive frame: example.com",
    "Visual files removed to fit ZIP byte budget: example.com",
])
def test_visual_capture_status_is_partial_when_another_page_is_withheld(tmp_path, issue):
    store = EvidenceStore(tmp_path / "evidence")
    for name in ("desktop.png", "mobile.png", "page.pdf"):
        store.save_bytes(f"hosts/example.com/pages/00-home/{name}", b"visual", sanitize=False)
    store.errors.append(issue)
    store.note_visual_capture("example.com", attempted=True, enabled=True)
    assert store.visual_captures["example.com"]["state"] == "partial"
    assert store.visual_captures["example.com"]["reason"] == issue


def test_visual_capture_status_is_partial_when_another_page_hits_file_budget(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    for name in ("desktop.png", "mobile.png", "page.pdf"):
        store.save_bytes(f"hosts/example.com/pages/00-home/{name}", b"visual", sanitize=False)
    store.omit_file("hosts/example.com/pages/01-about/desktop.png", state="omitted-budget")
    store.note_visual_capture("example.com", attempted=True, enabled=True)
    assert store.visual_captures["example.com"]["state"] == "partial"
    assert "budget" in store.visual_captures["example.com"]["reason"]


def test_visual_capture_status_reports_budget_when_all_visual_files_are_omitted(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    oversized = b"x" * (store.payload_limit + 1)
    for name in ("desktop.png", "mobile.png", "page.pdf"):
        assert store.save_bytes(f"hosts/example.com/pages/00-home/{name}", oversized,
                                sanitize=False) is None
    assert {item["state"] for item in store.files} == {"omitted-budget"}
    store.note_visual_capture("example.com", attempted=True, enabled=True)
    assert store.visual_captures["example.com"]["state"] == "omitted-budget"
    assert "budget" in store.visual_captures["example.com"]["reason"]


@pytest.mark.parametrize("attribute", ["nonce", "data-csrf"])
@pytest.mark.parametrize("value", [
    '"password=real-secret-123456"',
    'password=real-secret-123456',
    '"sk_live_1234567890abcdef"',
])
def test_visual_screen_never_masks_credentials_inside_public_attributes(attribute, value):
    markup = f'<script {attribute}={value}></script>'.encode()
    assert contains_visual_secret(markup, content_type="text/html")


@pytest.mark.parametrize("visible", [
    b'<p>private-csrf-123456</p>',
    b'<style>p::before {content:"private-csrf-123456"}</style>',
    b'<p>private-csrf-12345&#54;</p>',
])
def test_visual_screen_withholds_metadata_value_reused_in_renderable_markup(visible):
    markup = b'<script data-csrf="private-csrf-123456"></script>' + visible
    assert contains_visual_secret(markup, content_type="text/html")


@pytest.mark.parametrize("body,expected", [
    (b'function f(){nonce="style_nonce";this.State=nextState;token=state.token;Code=someCode}', True),
    (b'const userState="ready";trackingCode=nextCode;nonce="style_nonce"', True),
    (b'token="actual-secret-value"', True),
    (b'const config={"token":"actual-secret-value"}', True),
    (b'api_key=realSecretValue', True),
    (b'const userPassword="correct-horse-battery-staple";document.body.textContent=userPassword', True),
    (b'const operatorApiKey="real-secret-value"', True),
    (b'const userToken="actual-secret-value"', True),
    (b'const ticket="ST-0123456789abcdefgh";document.body.textContent=ticket', True),
    (b'const sessionTicket="ST-0123456789abcdefgh"', True),
    (b'const assertion="signed-assertion-value"', True),
    (b'const signedAssertion="signed-assertion-value"', True),
    (b'const samlResponse="signed-saml-response"', True),
    (b'const code="authorization-code-value"', True),
    (b'const state="authorization-state-value"', True),
    (b'const authCode="authorization-code-value"', True),
    (b'const oauthState="authorization-state-value"', True),
    (b'const loginCode="authorization-code-value"', True),
    (b'const ssoCode="authorization-code-value"', True),
    (b'const sessionState="authorization-state-value"', True),
    (b'const verificationCode="one-time-verification-value"', True),
    (b'const recoveryCode="account-recovery-value"', True),
    (b'const code=123456;document.body.textContent=code', True),
    (b'const token=123456;document.body.textContent=token', True),
    (b'const loginCode=123456', True),
    (b'const authCode=1234', True),
    (b'const verificationCode=123456', True),
    (b'const code=1_234_56', True),
    (b'const code=0x123456', True),
    (b'const token=0b101010', True),
    (b'const state=0o123456', True),
    (b'const code=1234n', True),
    (b'const token=0xABCDn', True),
    (b'const code=1e123', True),
    (b'const code=1.2e34', True),
    (b'const code=1.2e+34', True),
    (b'const code=12.3e4', True),
    (b'const code=.123e45', True),
    (b'const code=-.123e45', True),
    (b'const token=+1234', True),
    (b'const code=-123456', True),
    (b'const state=1.234', True),
    (b'const oauthState=123456', True),
    (b'const sessionTicket=123456', True),
    (b'const samlResponse=123456', True),
    (b'const code=42;const state=nextState', False),
    (b'const code=123456next;const token=123456_more', True),
    (b'const code=0x123456next;const state=1e123_more', True),
    (b'const state=0xFF', True),
    (b'const state=0xF;const code=1e2', False),
    (b'const state=-1;const code=1.2', False),
    (b'const state=42;const code=123;const token=nextToken', False),
    (b'const state=0||nextState', False),
    (b'const code=200||fallback', False),
    (b'const token=1&&nextToken', False),
    (b'const state=0?foo:bar', False),
    (b'const code=1+nextCode', False),
    (b'const state=.1??nextState', False),
    (b'const unrelatedValue=123456', False),
    (b'const userState="ready"', False),
    (b'const welcome=`Hello\nworld`;document.body.textContent=welcome', False),
    (b'const key="sk_live_1234567890abcdef"', True),
])
def test_visual_js_screen_allows_minified_code_but_blocks_credentials(body, expected):
    assert contains_visual_secret(body, content_type="application/javascript") is expected


@pytest.mark.parametrize("body,expected", [
    (b'const ticket=("ST-0123456789abcdefgh");document.body.textContent=ticket', True),
    (b'const token = ( ( "actual-secret-value" ) )', True),
    (b'const code=(\'authorization-code-value\')', True),
    (b'const code=(123456);document.body.textContent=code', True),
    (b'const token = ((0x123456))', True),
    (b'const token=(/*comment*/"authorization-code-value")', True),
    (b'const code=(// comment\n"authorization-code-value")', True),
    (b'const ticket=/* before */(/* slash / inside */("ST-0123456789abcdefgh"))', True),
    (b'const token=(/*comment*/123456)', True),
    (b'const code=(200||fallback)', False),
    (b'const token=((1&&nextToken))', False),
    (b'const code = (nextCode)', False),
    (b'const code=(/*comment*/ nextCode)', False),
    (b'const code=(// comment\n200||fallback)', False),
])
def test_visual_js_screen_handles_parenthesized_auth_literals(body, expected):
    assert contains_visual_secret(body, content_type="application/javascript") is expected


@pytest.mark.parametrize("body", [
    b'const ticket=`\nST-0123456789abcdefgh\n`;document.body.textContent=ticket',
    b'const token=(/* public */ `prefix-${secretValue}\n`)',
    b'const ticket=`\\`ST-0123456789abcdefgh`',
])
def test_visual_js_screen_blocks_multiline_auth_templates(body):
    assert contains_visual_secret(body, content_type="application/javascript")


@pytest.mark.parametrize("js", [
    b'const nonce="private-value-123456";ctx.fillText(nonce,10,10)',
    b'const nonce=/* generated */("private-value-123456");ctx.fillText(nonce,10,10)',
])
def test_visual_js_screen_blocks_nonce_before_canvas_renders_it(js):
    assert contains_visual_secret(js, content_type="application/javascript")


@pytest.mark.parametrize("body,content_type", [
    ('password="correct-horse-battery-staple"'.encode("utf-16"), "application/javascript"),
    ('token="actual-secret-value"'.encode("utf-16-le"),
     "application/javascript; charset=utf-16-le"),
])
def test_visual_js_screen_catches_utf16_credentials(body, content_type):
    assert contains_visual_secret(body, content_type=content_type)


@pytest.mark.asyncio
@pytest.mark.parametrize("content_type", ["application/javascript", "application/x-javascript"])
async def test_visual_only_browser_guard_keeps_safe_js_out_of_archive(tmp_path, content_type):
    js = b'function f(){this.State=nextState;token=state.token;Code=someCode}'
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/app.js", "GET", 200,
                      {"content-type": "application/javascript"}, js)
    assert store.responses[-1]["body_state"] == "omitted-sensitive"
    context = _BrowserContext()
    route = _BrowserRoute([_BrowserResponse(200, {"content-type": content_type}, js)],
                          context, _BrowserRequest(url="https://example.com/app.js"))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch, visual_only=True)
    await guard.handle(route)
    assert route.fulfilled and not route.aborted and not guard.incomplete


@pytest.mark.asyncio
async def test_visual_only_browser_guard_blocks_multiline_ticket_template(tmp_path):
    js = b'const ticket=`\nST-0123456789abcdefgh\n`;document.body.textContent=ticket'
    store = EvidenceStore(tmp_path / "evidence")
    context = _BrowserContext()
    route = _BrowserRoute([_BrowserResponse(200, {"content-type": "application/javascript"}, js)],
                          context, _BrowserRequest(url="https://example.com/app.js"))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch, visual_only=True)
    await guard.handle(route)
    assert route.aborted and not route.fulfilled and guard.sensitive_resource


@pytest.mark.asyncio
async def test_visual_only_browser_guard_blocks_nonce_canvas_script(tmp_path):
    js = b'const nonce="private-value-123456";ctx.fillText(nonce,10,10)'
    store = EvidenceStore(tmp_path / "evidence")
    context = _BrowserContext()
    route = _BrowserRoute([_BrowserResponse(200, {"content-type": "application/javascript"}, js)],
                          context, _BrowserRequest(url="https://example.com/app.js"))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch, visual_only=True)
    await guard.handle(route)
    assert route.aborted and not route.fulfilled and guard.sensitive_resource


def test_quoted_json_password_is_omitted_from_all_evidence(tmp_path):
    secret = b"correct-horse-battery-staple"
    body = b'{"password":"' + secret + b'"}'
    assert contains_secret(body)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/config", "GET", 200,
                      {"content-type": "application/json"}, body)
    assert store.save_bytes("page.html", b"<script>" + body + b"</script>") is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert secret not in (store.root / "manifest.json").read_bytes()
    assert secret not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(secret not in archive.read(name) for name in archive.namelist())


@pytest.mark.parametrize("markup", [
    b'<pre>{&quot;password&quot;:&quot;correct-horse-battery-staple&quot;}</pre>',
    b'<pre>{&#34;password&#34;:&#x22;correct-horse-battery-staple&#x22;}</pre>',
    b'<pre>{&amp;quot;password&amp;quot;:&amp;quot;correct-horse-battery-staple&amp;quot;}</pre>',
])
def test_html_entity_encoded_password_is_omitted_from_file_warc_and_zip(tmp_path, markup):
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "text/html"}, markup)
    assert store.save_bytes("server.html", markup) is None
    store.finalize()
    assert store.responses[0]["raw_sha256"] == hashlib.sha256(markup).hexdigest()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert store.files[0]["state"] == "omitted-sensitive"
    assert not (store.root / "server.html").exists()
    assert markup not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(markup not in archive.read(name) for name in archive.namelist())


def test_harmless_html_entities_remain_storable(tmp_path):
    markup = b'<pre>Tom &amp; Jerry said &quot;hello&quot; &#x26; goodbye.</pre>'
    assert not contains_secret(markup, content_type="text/html")
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "text/html"}, markup)
    assert store.save_bytes("server.html", markup) == "server.html"
    store.finalize()
    assert store.responses[0]["body_state"] == "stored"
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert archive.read("server.html") == markup


def test_utf16_html_entities_are_screened_after_charset_decoding():
    markup = '<pre>{&#34;password&#34;:&#34;correct-horse-battery-staple&#34;}</pre>'
    assert contains_secret(markup.encode("utf-16"), content_type="text/html")


def test_json_string_entities_are_screened_after_json_decoding():
    body = (b'{"source":"{\\u0026quot;password\\u0026quot;:'
            b'\\u0026quot;correct-horse-battery-staple\\u0026quot;}"}')
    assert contains_secret(body, content_type="application/json")


def test_excessive_entity_nesting_fails_closed():
    markup = b"&amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;quot;"
    outcome = []
    assert contains_secret(markup, content_type="text/html", outcome=outcome)
    assert outcome == ["omitted-inspection-budget"]


@pytest.mark.parametrize("markup", [
    '<input type="password" name="password" value="correct-horse-battery-staple">',
    "<INPUT VALUE='correct-horse-battery-staple' TYPE='PASSWORD'>",
    '<input value=correct-horse-battery-staple type=password>',
    '<input value="correct-horse-battery-staple" name="login_password" type="text">',
    '<input id="clientSecret" value="correct-horse-battery-staple">',
    '<input type="password" value="correct&#45;horse&#45;battery&#45;staple">',
    '<input type="text" name="login" autocomplete="current-password" value="correct-horse-battery-staple">',
    "<INPUT VALUE='correct-horse-battery-staple' AUTOCOMPLETE='section-login new-password'>",
    '<input value=correct-horse-battery-staple autocomplete=one-time-code>',
])
def test_populated_credential_input_is_omitted_from_evidence(tmp_path, markup):
    secret = b"correct-horse-battery-staple"
    body = ("<form>" + markup + "</form>").encode()
    assert contains_secret(body)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "text/html"}, body)
    assert store.save_bytes("server.html", body) is None
    assert store.save_bytes("assets/page.html", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert [item["state"] for item in store.files[:2]] == ["omitted-sensitive"] * 2
    assert body not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(body not in archive.read(name) for name in archive.namelist())
        assert all(secret not in archive.read(name) for name in archive.namelist())


def test_empty_credential_inputs_remain_storable():
    assert not contains_secret(b'<input type="password" value=""><input name="password">')


def test_utf16_credential_input_is_omitted_after_decoding(tmp_path):
    body = '<input value="private-value" type="password">'.encode("utf-16")
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "text/html"}, body)
    assert store.save_bytes("server.html", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert body not in (store.root / "responses.warc").read_bytes()


@pytest.mark.parametrize("encoding,content_type", [
    ("utf-16", "application/json"),
    ("utf-16-le", "application/json; charset=utf-16-le"),
    ("utf-16-be", "application/octet-stream"),
    ("utf-32", "application/json"),
])
def test_encoded_password_is_omitted_from_warc_and_file_copy(tmp_path, encoding, content_type):
    body = '{"password":"correct-horse-battery-staple"}'.encode(encoding)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/config.json", "GET", 200,
                      {"content-type": content_type}, body)
    assert store.save_bytes("assets/config.json", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == (
        "omitted-uninspected" if encoding == "utf-16-be" else "omitted-sensitive")
    assert store.responses[0]["raw_sha256"] == hashlib.sha256(body).hexdigest()
    assert store.files[0]["state"] == (
        "omitted-uninspected" if encoding in {"utf-16-le", "utf-16-be"}
        else "omitted-sensitive")
    assert body not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(body not in archive.read(name) for name in archive.namelist())


def test_uninspectable_nul_body_is_omitted(tmp_path):
    body = b"\x00\xff\x00\xfeprivate\x00"
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/data", "GET", 200,
                      {"content-type": "application/octet-stream"}, body)
    assert store.save_bytes("assets/data.bin", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-uninspected"
    assert body not in (store.root / "responses.warc").read_bytes()


def test_standalone_bearer_credential_is_omitted_from_all_evidence(tmp_path):
    secret = b"Bearer abcdefghijklmnopqrstuvwxyz123456"
    body = b'const authorization = "' + secret + b'";'
    assert contains_secret(body)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/app.js", "GET", 200,
                      {"content-type": "application/javascript"}, body)
    assert store.save_bytes("assets/app.js", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert store.files[0]["state"] == "omitted-sensitive"
    assert secret not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(secret not in archive.read(name) for name in archive.namelist())


@pytest.mark.parametrize("body", [
    b'{"password": "correct-horse-battery-staple"}',
    b"{'api_key': 'long-secret-value'}",
    b'{"client_secret":"long-secret-value"}',
    b'{"password":"abc"}',
])
def test_quoted_credential_fields_are_sensitive(body):
    assert contains_secret(body)


@pytest.mark.parametrize("uri", [
    b"postgres://reader:correct-horse-battery-staple@db.example.com/app",
    b"postgres://:correct-horse-battery-staple@db.example.com/app",
    b"//reader:correct-horse-battery-staple@db.example.com/app",
])
def test_uri_userinfo_password_is_omitted_from_evidence(tmp_path, uri):
    secret = b"correct-horse-battery-staple"
    body = b'{"database":"' + uri + b'"}'
    assert contains_secret(body)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/config.json", "GET", 200,
                      {"content-type": "application/json"}, body)
    assert store.save_bytes("assets/config.json", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert secret not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(secret not in archive.read(name) for name in archive.namelist())


def test_source_map_over_four_megabytes_is_omitted_from_warc_and_asset(tmp_path):
    body = b'{"mappings":"' + b"A" * 5_000_000 + b'"}'
    store = EvidenceStore(tmp_path / "evidence", max_bytes=20_000_000)
    url = "https://example.com/app.js.map"
    store.record_http(url, "GET", 200, {"content-type": "application/json"}, body)
    assert store.save_bytes("assets/hashed.txt", body, source_url=url) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-artifact-size"
    assert store.files[0]["state"] == "omitted-artifact-size"
    assert body not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(body not in archive.read(name) for name in archive.namelist())


@pytest.mark.parametrize("url,chain", [
    ("https://example.com/app.js.map", False),
    ("https://example.com/opaque", True),
])
def test_json_escaped_source_content_secret_is_omitted_everywhere(tmp_path, url, chain):
    body = json.dumps({"version": 3, "sourcesContent": [
        'const config = {"password":"correct-horse-battery-staple"};'
    ]}).encode()
    assert contains_secret(body)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http(url, "GET", 200, {"content-type": "application/octet-stream"},
                      body, source_map_chain=chain)
    assert store.save_bytes("assets/map.txt", body,
                            source_url="https://example.com/app.js.map") is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-sensitive"
    assert store.files[0]["state"] == "omitted-sensitive"
    assert body not in (store.root / "responses.warc").read_bytes()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(body not in archive.read(name) for name in archive.namelist())


def test_malformed_source_map_fails_closed(tmp_path):
    body = b'{"version":3,"sourcesContent":["incomplete"'
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/opaque", "GET", 200,
                      {"content-type": "application/octet-stream"}, body,
                      source_map_chain=True)
    assert store.save_bytes("assets/map.txt", body,
                            source_url="https://example.com/app.js.map") is None
    assert store.responses[0]["body_state"] == "omitted-uninspected"


def test_json_inspection_fails_closed_before_parsing_large_document(monkeypatch):
    import teardown.evidence as evidence

    def unexpected_parse(_):
        raise AssertionError("oversized JSON was parsed")

    monkeypatch.setattr(evidence.json, "loads", unexpected_parse)
    assert contains_secret(b'{"data":"' + b"a" * 2_000_000 + b'"}')


def test_json_inspection_fails_closed_on_many_nodes_or_decoded_characters():
    assert contains_secret(json.dumps([0] * 25_000).encode())
    assert contains_secret(json.dumps(["a" * 600_000, "b" * 600_000]).encode())


def test_clean_three_megabyte_source_map_is_retained(tmp_path):
    body = json.dumps({"version": 3, "mappings": "A" * 3_000_000}).encode()
    url = "https://example.com/app.js.map"
    store = EvidenceStore(tmp_path / "evidence", max_bytes=10_000_000)
    store.record_http(url, "GET", 200, {"content-type": "application/json"}, body)
    assert store.save_bytes("assets/app.map", body, source_url=url) == "assets/app.map"
    store.finalize()
    assert store.responses[0]["body_state"] == "stored"
    assert store.files[0]["state"] == "stored"


def test_json_inspection_budget_is_not_labeled_confirmed_secret(tmp_path):
    body = json.dumps({"version": 3, "sourcesContent": ["ok"] * 25_000}).encode()
    url = "https://example.com/app.js.map"
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http(url, "GET", 200, {"content-type": "application/json"}, body)
    assert store.save_bytes("assets/app.map", body, source_url=url) is None
    assert store.responses[0]["body_state"] == "omitted-inspection-budget"
    assert store.files[0]["state"] == "omitted-inspection-budget"


def test_malformed_map_is_labeled_uninspected(tmp_path):
    body = b'{"version":3,"sourcesContent":["incomplete"'
    url = "https://example.com/app.js.map"
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http(url, "GET", 200, {"content-type": "application/json"}, body)
    assert store.save_bytes("assets/app.map", body, source_url=url) is None
    assert store.responses[0]["body_state"] == "omitted-uninspected"
    assert store.files[0]["state"] == "omitted-uninspected"


def test_record_http_screens_same_unencoded_body_once(tmp_path, monkeypatch):
    import teardown.evidence as evidence

    original = evidence.contains_secret
    inspected = []

    def counting_screen(body, **kwargs):
        inspected.append(body)
        return original(body, **kwargs)

    monkeypatch.setattr(evidence, "contains_secret", counting_screen)
    store = EvidenceStore(tmp_path / "evidence")
    store.record_http("https://example.com/data", "GET", 200,
                      {"content-type": "application/json"}, b'{"ok":true}')
    assert len(inspected) == 1


def test_no_artifacts_omits_source_map_even_under_hashed_asset_name(tmp_path):
    body = b'{"version":3,"sources":["private-source.ts"],"mappings":"AAAA"}'
    url = "https://example.com/app.js.MAP?version=1"
    store = EvidenceStore(tmp_path / "evidence", include_source_maps=False)
    store.record_http(url, "GET", 200, {"content-type": "application/json"}, body)
    assert store.save_bytes("hosts/example.com/assets/hashed.txt", body,
                            source_url=url) is None
    assert store.save_bytes("hosts/example.com/assets/another.map", body) is None
    store.finalize()
    assert store.responses[0]["body_state"] == "omitted-no-artifacts"
    assert [item["state"] for item in store.files[:2]] == ["omitted-no-artifacts"] * 2
    assert not (store.root / "hosts/example.com/assets/hashed.txt").exists()
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(body not in archive.read(name) for name in archive.namelist())


def test_store_budget_marks_omissions(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    store.save_bytes("page.html", b"x" * 1_000_001, source_url="https://example.com/")
    info = store.finalize()
    assert info.omitted_count >= 1
    assert not (store.root / "page.html").exists()
    assert (store.root / "bundle.zip").stat().st_size <= store.max_bytes


def test_warc_survives_payload_budget_and_counts_omission_once(tmp_path):
    store = EvidenceStore(tmp_path / "evidence", max_bytes=1_000_000)
    body = hashlib.shake_256(b"teardown-warc-budget-test").digest(950_000).replace(b"\x00", b"\x01")
    assert not contains_secret(body)
    store.record_http("https://example.com/", "GET", 200,
                      {"content-type": "application/octet-stream"}, body)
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


def test_extract_page_resolves_relative_urls_against_first_safe_base():
    extracted = extract_page(
        '<base href="/docs/"><base href="/ignored/">'
        '<a href="guide">Guide</a><img src="logo.png">',
        "https://example.com/start")
    assert extracted["links"] == ["https://example.com/docs/guide"]
    assert extracted["assets"] == ["https://example.com/docs/logo.png"]


@pytest.mark.parametrize("base", ["https://evil.example/docs/",
                                    "/docs/?token=private", "javascript:alert(1)"])
def test_extract_page_ignores_unsafe_base(base):
    extracted = extract_page(f'<base href="{base}"><a href="guide">Guide</a>',
                             "https://example.com/start")
    assert extracted["links"] == ["https://example.com/guide"]


def test_extract_page_first_empty_base_uses_document_url():
    extracted = extract_page('<base href=""><base href="/docs/">'
                             '<a href="child">Child</a>',
                             "https://example.com/start")
    assert extracted["links"] == ["https://example.com/child"]


def test_extract_page_malformed_base_and_link_do_not_abort():
    extracted = extract_page('<base href="http://[invalid">'
                             '<a href="http://[invalid">Bad</a>'
                             '<img src="http://[invalid">'
                             '<a href="child">Child</a>',
                             "https://example.com/start")
    assert extracted["links"] == ["https://example.com/child"]
    assert extracted["assets"] == []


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


class _BrowserRequest:
    method = "GET"

    def __init__(self, url="https://example.com/", redirected_from=None,
                 navigation=False):
        self.url = url
        self.redirected_from = redirected_from
        self.navigation = navigation

    def is_navigation_request(self):
        return self.navigation

    async def all_headers(self):
        return {"accept": "text/html"}


class _BrowserContext:
    def __init__(self):
        self.cookie_urls = set()

    async def cookies(self, url):
        return [{"name": "session"}] if url in self.cookie_urls else []


class _BrowserResponse:
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.truncated = (len(body) > 4_000_000 or
                          int(self.headers.get("content-length", 0)) > 4_000_000)


class _BrowserRoute:
    def __init__(self, responses, context, request=None):
        self.request = request or _BrowserRequest()
        self.responses = responses
        self.context = context
        self.fetched = []
        self.aborted = False
        self.fulfilled = None

    async def fetch(self, method, url, **kwargs):
        self.fetched.append({"method": method, "url": url, **kwargs})
        response = self.responses.pop(0)
        if "set-cookie" in response.headers:
            from urllib.parse import urljoin
            self.context.cookie_urls.add(urljoin(url, response.headers["location"]))
        return response

    async def abort(self):
        self.aborted = True

    async def fulfill(self, **kwargs):
        self.fulfilled = kwargs


@pytest.mark.asyncio
@pytest.mark.parametrize("location,cookie", [
    ("https://evil.example/escape", False),
    ("/private", True),
])
async def test_browser_redirect_blocks_scope_and_cookies(location, cookie):
    context = _BrowserContext()
    headers = {"location": location}
    if cookie:
        headers["set-cookie"] = "session=private"
    route = _BrowserRoute([_BrowserResponse(302, headers)], context)
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch)
    await guard.handle(route)
    assert route.aborted
    assert not route.fulfilled
    assert len(route.fetched) == 1
    assert route.fetched[0]["url"] == "https://example.com/"
    assert store.errors
    assert guard.incomplete


@pytest.mark.asyncio
@pytest.mark.parametrize("source,destination", [
    ("https://example.com/css/site.css", "/styles/site.css"),
    ("https://example.com/js/main.js", "/modules/main.js"),
])
async def test_browser_resource_redirect_marks_capture_incomplete(source, destination):
    context = _BrowserContext()
    route = _BrowserRoute([
        _BrowserResponse(302, {"location": destination}),
        _BrowserResponse(200, {"content-type": "text/css"}, b"body {}"),
    ], context, _BrowserRequest(url=source))
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch)
    await guard.handle(route)
    assert route.aborted
    assert route.fulfilled is None
    assert [item["url"] for item in route.fetched] == [source]
    assert guard.requests == 1
    assert guard.incomplete
    assert store.errors == ["Chromium subresource redirect blocked: effective URL unavailable"]


@pytest.mark.asyncio
async def test_browser_navigation_redirect_does_not_reach_chromium():
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    route = _BrowserRoute([_BrowserResponse(302, {"location": "/next"})], context,
                          _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=route.fetch)
    await guard.handle(route)
    assert route.aborted
    assert route.fulfilled is None
    assert store.errors == ["Chromium navigation changed after preflight"]


@pytest.mark.asyncio
async def test_navigation_preflight_resolves_same_host_and_rejects_escape():
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    responses = [
        _BrowserResponse(302, {"location": "/dir/home"}),
        _BrowserResponse(200, {"content-type": "text/html"}, b"public"),
    ]
    seen = []

    async def fetch_one(method, url, **kwargs):
        seen.append(url)
        return responses.pop(0)

    resolved = await resolve_browser_navigation("https://example.com/start", "example.com",
                                                store, fetch_one)
    assert resolved == "https://example.com/dir/home"
    assert seen == ["https://example.com/start", "https://example.com/dir/home"]
    responses[:] = [_BrowserResponse(302, {"location": "https://elsewhere.test/offhost"})]
    assert await resolve_browser_navigation("https://example.com/start", "example.com",
                                            store, fetch_one) is None
    assert seen[-1] == "https://example.com/start"


@pytest.mark.asyncio
async def test_browser_guard_allows_concurrent_bounded_fetches():
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    active = 0
    peak = 0

    async def fetch_one(method, url, **kwargs):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        return _BrowserResponse(200, {"content-type": "text/html"}, b"public")

    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=fetch_one)
    routes = [_BrowserRoute([], context) for _ in range(5)]
    await asyncio.gather(*(guard.handle(route) for route in routes))
    assert peak > 1
    assert all(route.fulfilled and not route.aborted for route in routes)
    assert guard.requests == 5


@pytest.mark.asyncio
@pytest.mark.parametrize("visual_only", [False, True])
@pytest.mark.parametrize("redirect_timing", [None, "navigation", "screenshot"])
@pytest.mark.parametrize("rendered_password", [False, True, "mobile", "late", "autocomplete", "shadow", "iframe", "iframe_text", "iframe_late", "iframe_shadow_text", "iframe_shadow_late"])
async def test_browser_context_guards_popup_first_request_before_navigation(
        tmp_path, monkeypatch, redirect_timing, rendered_password, visual_only):
    store = EvidenceStore(tmp_path / "evidence")
    fetched = []
    public_html = ('<script nonce="public-nonce-123456" '
                   'data-csrf="public-csrf-123456">void 0</script>')
    sanitized_public_html = '<script data-teardown-public="omitted">void 0</script>'

    class Client:
        async def browser_fetch_one(self, method, url, **kwargs):
            fetched.append(url)
            if url.endswith("/css/site.css"):
                return _BrowserResponse(302, {"location": "/styles/site.css"})
            body = public_html.encode() if visual_only else b"<h1>Public</h1>"
            return _BrowserResponse(200, {"content-type": "text/html"}, body)

    class Frame:
        async def evaluate(self, expression):
            if "document.documentElement.outerHTML" in expression:
                if rendered_password == "iframe_text" or (rendered_password == "iframe_late" and page.late):
                    return '<p>{"password":"correct-horse-battery-staple"}</p>'
                if ("shadowRoot.innerHTML" in expression
                        and (rendered_password == "iframe_shadow_text"
                             or (rendered_password == "iframe_shadow_late" and page.late))):
                    return '<p>Public</p><pre>password: correct-horse-battery-staple</pre>'
                return sanitized_public_html if visual_only else "<p>Public</p>"
            return (rendered_password == "iframe" and "querySelectorAll('*')" in expression
                    and "node.autocomplete" in expression and "shadowRoot" in expression)

    class Page:
        def __init__(self, context):
            self.context = context
            self.mobile = False
            self.late = False
            self.frames = [self, Frame()]
            nonlocal page
            page = self

        async def route(self, pattern, handler):
            pass

        async def goto(self, url, **kwargs):
            socket = SimpleNamespace(closed=False)

            async def close():
                socket.closed = True

            socket.close = close
            assert self.context.web_socket_pattern.match("wss://example.com/live")
            await self.context.web_socket_handler(socket)
            assert socket.closed
            self.context.socket = socket
            popup_request = _BrowserRequest("https://offhost.test/private", navigation=True)
            popup_route = _BrowserRoute([], self.context, popup_request)
            if self.context.handler is not None:
                await self.context.handler(popup_route)
            self.context.popup_route = popup_route
            if redirect_timing == "navigation":
                style_request = _BrowserRequest("https://example.com/css/site.css")
                style_route = _BrowserRoute([], self.context, style_request)
                await self.context.handler(style_route)
                self.context.style_route = style_route

        async def wait_for_timeout(self, ms):
            pass

        async def content(self):
            if rendered_password in {True, "iframe"} and redirect_timing is None:
                raise AssertionError("sensitive browser page must not be captured")
            return "<h1>Public</h1>"

        async def evaluate(self, expression):
            if "document.documentElement.outerHTML" in expression:
                if visual_only and "shadowRoot.innerHTML" not in expression:
                    return "<h1>Public</h1>"
                return sanitized_public_html if visual_only else "<h1>Public</h1>"
            if "querySelectorAll('*')" in expression:
                return (rendered_password is True
                        or (rendered_password == "mobile" and self.mobile)
                        or (rendered_password == "late" and self.late)
                        or (rendered_password == "autocomplete"
                            and "node.autocomplete" in expression
                            and "current-password" in expression)
                        or (rendered_password == "shadow" and "shadowRoot" in expression))
            return True

        async def screenshot(self, **kwargs):
            if self.mobile and rendered_password == "mobile":
                raise AssertionError("sensitive mobile page must not be captured")
            if self.mobile and rendered_password == "late":
                self.late = True
            if rendered_password in {"iframe_late", "iframe_shadow_late"}:
                self.late = True
            if redirect_timing == "screenshot" and not getattr(self.context, "style_route", None):
                style_request = _BrowserRequest("https://example.com/css/site.css")
                style_route = _BrowserRoute([], self.context, style_request)
                await self.context.handler(style_route)
                self.context.style_route = style_route
            return b"image"

        async def pdf(self, **kwargs):
            return b"pdf"

        async def set_viewport_size(self, size):
            self.mobile = True

    class Context(_BrowserContext):
        def __init__(self):
            super().__init__()
            self.handler = None
            self.popup_route = None
            self.web_socket_handler = None

        async def route(self, pattern, handler):
            self.handler = handler

        async def route_web_socket(self, pattern, handler):
            self.web_socket_pattern = pattern
            self.web_socket_handler = handler

        async def new_page(self):
            assert self.web_socket_handler is not None
            return Page(self)

        async def new_cdp_session(self, page):
            # Encoded MIME parts can hide raw tokens from the archive screen.
            data = base64.b64encode(public_html.encode()).decode() if visual_only else "mhtml"
            return SimpleNamespace(send=lambda *args: asyncio.sleep(0, result={"data": data}))

    context = Context()
    page = None

    class Browser:
        async def new_context(self, **kwargs):
            assert kwargs["java_script_enabled"] is not visual_only
            return context

        async def close(self):
            pass

    class Playwright:
        async def __aenter__(self):
            return SimpleNamespace(chromium=SimpleNamespace(launch=lambda **kwargs:
                                   asyncio.sleep(0, result=Browser())))

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "playwright.async_api",
                        SimpleNamespace(async_playwright=lambda: Playwright()))
    await capture_browser("https://example.com/", store, "browser", fetcher=Client(),
                          visual_only=visual_only)
    assert context.popup_route is not None
    assert context.popup_route.aborted
    assert context.socket.closed
    if redirect_timing == "navigation" or (redirect_timing == "screenshot" and rendered_password in {False, "mobile", "late"}):
        assert context.style_route.aborted
        assert fetched == ["https://example.com/", "https://example.com/css/site.css"]
        assert not list((store.root / "browser").glob("*"))
        reason = ("populated credential input" if rendered_password in {"mobile", "late"} and redirect_timing == "screenshot"
                  else "incomplete capture")
        assert f"Browser artifacts omitted for {reason}: example.com" in store.errors
    elif rendered_password:
        expected = ["https://example.com/"]
        if rendered_password in {"iframe_late", "iframe_shadow_late"} and redirect_timing == "screenshot":
            expected.append("https://example.com/css/site.css")
        assert fetched == expected
        assert not list((store.root / "browser").glob("*"))
        reason = ("sensitive frame" if rendered_password in
                  {"iframe_text", "iframe_late", "iframe_shadow_text", "iframe_shadow_late"}
                  else "populated credential input")
        assert f"Browser artifacts omitted for {reason}: example.com" in store.errors
    else:
        assert fetched == ["https://example.com/"]
        assert (store.root / "browser/desktop.png").exists()
        assert (store.root / "browser/mobile.png").exists()
        assert (store.root / "browser/page.pdf").exists()
        assert (store.root / "browser/rendered.html").exists() is not visual_only
        assert (store.root / "browser/page.mhtml").exists() is not visual_only
        if visual_only:
            assert {item["path"] for item in store.files if item["state"] == "omitted-visual-only"} == {
                "browser/rendered.html", "browser/page.mhtml"}


@pytest.mark.asyncio
async def test_blocked_sensitive_main_navigation_is_reported_as_withheld(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path / "evidence")

    class Client:
        def __init__(self):
            self.calls = 0

        async def browser_fetch_one(self, method, url, **kwargs):
            self.calls += 1
            body = (b"<p>Public</p>" if self.calls == 1
                    else b"<p>password=private-value-123456</p>")
            return _BrowserResponse(200, {"content-type": "text/html"}, body)

    class Page:
        def __init__(self, context):
            self.context = context

        async def goto(self, url, **kwargs):
            route = _BrowserRoute([], self.context, _BrowserRequest(url, navigation=True))
            await self.context.handler(route)
            assert route.aborted and not route.fulfilled
            raise RuntimeError("navigation aborted")

    class Context(_BrowserContext):
        async def route(self, pattern, handler):
            self.handler = handler

        async def route_web_socket(self, pattern, handler):
            pass

        async def new_page(self):
            return Page(self)

    class Browser:
        async def new_context(self, **kwargs):
            return Context()

        async def close(self):
            pass

    class Playwright:
        async def __aenter__(self):
            return SimpleNamespace(chromium=SimpleNamespace(launch=lambda **kwargs:
                                   asyncio.sleep(0, result=Browser())))

        async def __aexit__(self, *args):
            pass

    monkeypatch.setitem(sys.modules, "playwright.async_api",
                        SimpleNamespace(async_playwright=lambda: Playwright()))
    await capture_browser("https://example.com/", store, "browser", fetcher=Client(),
                          visual_only=True)
    store.note_visual_capture("example.com", attempted=True, enabled=True)
    assert store.visual_captures["example.com"]["state"] == "withheld-sensitive"
    assert "Browser artifacts omitted for sensitive resource: example.com" in store.errors
    assert not list((store.root / "browser").glob("*"))


@pytest.mark.asyncio
@pytest.mark.parametrize("unsanitized_rendered_markup", [None, "frame", "top", "blocked_iframe",
                                                         "late_text"])
async def test_visual_only_static_capture_disables_canvas_script(
        tmp_path, monkeypatch, unsanitized_rendered_markup):
    html = ('<style>script {display:block}'
            'script::before {content:attr(nonce)}'
            'script::after {content:attr(data-csrf)}'
            'meta {display:block} meta::before {content:attr(content)}</style>'
            '<meta name="csrf-token" content="public-meta-123456">'
            '<h1>Public</h1><script nonce="public-nonce-123456" '
            'data-csrf="public-csrf-123456">'
            'const painted=atob("cHJpdmF0ZS12YWx1ZQ==");ctx.fillText(painted,10,10)'
            '</script>')
    embedded_html = ('<style>script::after {content:attr(data-csrf)}</style>'
                     '<script data-csrf="private-csrf-123456">void 0</script>')
    if unsanitized_rendered_markup == "frame":
        html += ('<iframe src="data:text/html;base64,'
                 + base64.b64encode(embedded_html.encode()).decode() + '"></iframe>')
    elif unsanitized_rendered_markup == "blocked_iframe":
        html += '<iframe src="/frame"></iframe>'
    assert contains_secret(html.encode(), content_type="text/html")
    assert not contains_visual_secret(html.encode(), content_type="text/html")
    store = EvidenceStore(tmp_path / "evidence")

    class Client:
        async def browser_fetch_one(self, method, url, **kwargs):
            return _BrowserResponse(200, {"content-type": "text/html"}, html.encode())

    class Page:
        def __init__(self, context):
            self.context = context
            self.frames = [self, Frame()] if unsanitized_rendered_markup == "frame" else [self]
            self.markup_reads = 0

        async def goto(self, url, **kwargs):
            route = _BrowserRoute([], self.context, _BrowserRequest(url, navigation=True))
            await self.context.handler(route)
            assert route.fulfilled and not route.aborted
            self.rendered_html = route.fulfilled["body"].decode()
            if unsanitized_rendered_markup == "blocked_iframe":
                frame_url = "https://example.com/frame"
                self.context.cookie_urls.add(frame_url)
                frame_route = _BrowserRoute([], self.context,
                                            _BrowserRequest(frame_url, navigation=True))
                await self.context.handler(frame_route)
                assert frame_route.aborted and frame_route.fulfilled is None
            if self.context.java_script_enabled:
                self.context.canvas_script_executions += 1

        async def wait_for_timeout(self, ms):
            pass

        async def evaluate(self, expression):
            if "document.documentElement.outerHTML" in expression:
                self.markup_reads += 1
                if unsanitized_rendered_markup == "late_text" and self.markup_reads == 4:
                    return self.rendered_html + '<p>public-csrf-123456</p>'
                if unsanitized_rendered_markup == "top":
                    return self.rendered_html + embedded_html
                return self.rendered_html
            if "querySelectorAll('*')" in expression:
                return False
            return True

        async def screenshot(self, **kwargs):
            markup = self.rendered_html
            if unsanitized_rendered_markup in {"frame", "top"}:
                markup += embedded_html
            return ("static screenshot: " + markup).encode()

        async def pdf(self, **kwargs):
            markup = self.rendered_html
            if unsanitized_rendered_markup in {"frame", "top"}:
                markup += embedded_html
            return ("static pdf: " + markup).encode()

        async def set_viewport_size(self, size):
            pass

    class Frame:
        async def evaluate(self, expression):
            if "document.documentElement.outerHTML" in expression:
                return embedded_html
            return False

    class Context(_BrowserContext):
        def __init__(self, java_script_enabled):
            super().__init__()
            self.java_script_enabled = java_script_enabled
            self.canvas_script_executions = 0

        async def route(self, pattern, handler):
            self.handler = handler

        async def route_web_socket(self, pattern, handler):
            pass

        async def new_page(self):
            return Page(self)

    class Browser:
        async def new_context(self, **kwargs):
            context = Context(kwargs.get("java_script_enabled", True))
            contexts.append(context)
            return context

        async def close(self):
            pass

    class Playwright:
        async def __aenter__(self):
            return SimpleNamespace(chromium=SimpleNamespace(launch=lambda **kwargs:
                                   asyncio.sleep(0, result=Browser())))

        async def __aexit__(self, *args):
            pass

    contexts = []
    monkeypatch.setitem(sys.modules, "playwright.async_api",
                        SimpleNamespace(async_playwright=lambda: Playwright()))
    await capture_browser("https://example.com/", store, "browser", fetcher=Client(),
                          visual_only=True)
    assert len(contexts) == 1
    assert contexts[0].java_script_enabled is False
    assert contexts[0].canvas_script_executions == 0
    if unsanitized_rendered_markup:
        reason = ("incomplete capture" if unsanitized_rendered_markup == "blocked_iframe"
                  else "sensitive frame")
        assert f"Browser artifacts omitted for {reason}: example.com" in store.errors
        assert not list((store.root / "browser").glob("*"))
        return
    for name in ("desktop.png", "mobile.png", "page.pdf"):
        visual = (store.root / "browser" / name).read_bytes()
        assert b"content:attr(nonce)" in visual
        assert b"content:attr(data-csrf)" in visual
        assert b"content:attr(content)" in visual
        assert b"public-nonce-123456" not in visual
        assert b"public-csrf-123456" not in visual
        assert b"public-meta-123456" not in visual
    assert not (store.root / "browser/rendered.html").exists()
    assert not (store.root / "browser/page.mhtml").exists()


@pytest.mark.asyncio
async def test_browser_frame_screen_fails_closed_on_evaluation_error():
    class Frame:
        async def evaluate(self, expression):
            raise RuntimeError("frame detached")

    assert await _has_populated_browser_input(SimpleNamespace(frames=[Frame()]))


@pytest.mark.asyncio
async def test_browser_frame_screen_fails_closed_on_frame_cap():
    assert await _has_populated_browser_input(SimpleNamespace(frames=[object()] * 17))


@pytest.mark.asyncio
async def test_browser_frame_content_screen_fails_closed_on_error_and_oversize():
    class Frame:
        def __init__(self, result=None, error=False):
            self.result = result
            self.error = error

        async def evaluate(self, expression):
            if self.error:
                raise RuntimeError("frame detached")
            return self.result

    assert await _unsafe_browser_frames(SimpleNamespace(frames=[Frame(error=True)]))
    assert await _unsafe_browser_frames(SimpleNamespace(frames=[Frame(None)]))
    assert await _unsafe_browser_frames(SimpleNamespace(frames=[Frame("x" * 4_000_001)]))
    assert await _unsafe_browser_frames(SimpleNamespace(frames=[Frame("<p>public</p>")] * 17))


@pytest.mark.asyncio
async def test_browser_frame_content_screens_html_entities():
    class Frame:
        async def evaluate(self, expression):
            return '<pre>{&quot;password&quot;:&quot;correct-horse-battery-staple&quot;}</pre>'

    assert await _unsafe_browser_frames(SimpleNamespace(frames=[Frame()]))


@pytest.mark.asyncio
async def test_browser_frame_screen_withholds_reused_masked_value():
    class Frame:
        async def evaluate(self, expression):
            return '<p>private-csrf-12345&#54;</p>'

    assert await _unsafe_browser_frames(
        SimpleNamespace(frames=[Frame()]), {b"private-csrf-123456"})


@pytest.mark.asyncio
async def test_browser_response_secret_aborts_before_fulfill():
    context = _BrowserContext()
    route = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/html"},
                                           b'<p>{"password":"correct-horse-battery-staple"}</p>')],
                          context)
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=route.fetch)
    await guard.handle(route)
    assert route.aborted and route.fulfilled is None and guard.incomplete
    assert guard.sensitive_resource
    assert "Chromium resource blocked: sensitive content" in store.errors


@pytest.mark.asyncio
async def test_browser_terminal_set_cookie_is_not_given_to_chromium():
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []

    class CookieRoute(_BrowserRoute):
        async def fetch(self, method, url, **kwargs):
            self.fetched.append({"method": method, "url": url, **kwargs})
            return self.responses.pop(0)

        async def fulfill(self, **kwargs):
            await super().fulfill(**kwargs)
            if "set-cookie" in {key.lower() for key in kwargs["headers"]}:
                context.cookie_urls.add("https://example.com/app.js")

    page = CookieRoute([_BrowserResponse(200, {"content-type": "text/html",
                                               "set-cookie": "session=private"},
                                         b"<h1>Public</h1>")],
                       context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=page.fetch)
    await guard.handle(page)
    assert page.fulfilled
    assert "set-cookie" not in {key.lower() for key in page.fulfilled["headers"]}
    asset = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/javascript"},
                                           b"void 0")], context,
                          _BrowserRequest(url="https://example.com/app.js"))
    guard.fetch_one = asset.fetch
    await guard.handle(asset)
    assert asset.fulfilled and not asset.aborted and not guard.incomplete


@pytest.mark.asyncio
async def test_browser_blocked_same_host_asset_marks_capture_incomplete():
    context = _BrowserContext()
    context.cookie_urls.add("https://example.com/app.js")
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    asset = _BrowserRoute([], context, _BrowserRequest(url="https://example.com/app.js"))
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=asset.fetch)
    await guard.handle(asset)
    assert asset.aborted and guard.incomplete


@pytest.mark.asyncio
@pytest.mark.parametrize("failure,error", [
    ("headers", "Chromium request blocked: headers unavailable"),
    ("redirect", "Chromium request blocked: browser redirect"),
    ("cookies", "Chromium request blocked: cookies unavailable"),
    ("request_cap", "Chromium request blocked: request cap"),
    ("fetch", "Chromium request blocked: fetch failed"),
    ("size", "Chromium resource blocked: size cap"),
])
async def test_browser_failed_same_host_asset_marks_capture_incomplete(failure, error):
    class HeaderlessRequest(_BrowserRequest):
        async def all_headers(self):
            raise RuntimeError("headers unavailable")

    class CookielessContext(_BrowserContext):
        async def cookies(self, url):
            raise RuntimeError("cookies unavailable")

    context = CookielessContext() if failure == "cookies" else _BrowserContext()
    request = (HeaderlessRequest(url="https://example.com/app.css") if failure == "headers"
               else _BrowserRequest(url="https://example.com/app.css",
                                    redirected_from=object() if failure == "redirect" else None))
    response = (_BrowserResponse(None) if failure == "fetch" else
                _BrowserResponse(200, {"content-length": "4000001"}) if failure == "size" else
                _BrowserResponse(200, {"content-type": "text/css"}, b"body{}"))
    asset = _BrowserRoute([response], context, request)
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=asset.fetch)
    if failure == "request_cap":
        guard.requests = 60
    await guard.handle(asset)
    assert asset.aborted and asset.fulfilled is None
    assert guard.incomplete
    assert store.errors == [error]


@pytest.mark.asyncio
async def test_browser_blocked_off_host_asset_keeps_capture_eligible():
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    asset = _BrowserRoute([], context, _BrowserRequest(url="https://cdn.example.net/style.css"))
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=asset.fetch)
    await guard.handle(asset)
    assert asset.aborted and not asset.fulfilled
    assert asset.fetched == []
    assert not guard.incomplete


@pytest.mark.asyncio
async def test_visual_only_browser_accepts_public_nonce_and_csrf_but_not_password():
    public_html = (b'<html><script nonce="public-nonce-123456" '
                   b'data-csrf="public-csrf-123456">void 0</script></html>')
    assert contains_secret(public_html, content_type="text/html")
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    allowed = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/html"}, public_html)],
                            context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=allowed.fetch, visual_only=True)
    await guard.handle(allowed)
    assert allowed.fulfilled and not allowed.aborted
    assert not guard.incomplete

    unsafe = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/html"},
                                            public_html + b'<p>password: real-secret-123456</p>')],
                           context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=unsafe.fetch, visual_only=True)
    await guard.handle(unsafe)
    assert unsafe.aborted and unsafe.fulfilled is None and guard.incomplete

    reused = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/html"},
                                            public_html + b'<p>public-csrf-123456</p>')],
                           context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=reused.fetch, visual_only=True)
    await guard.handle(reused)
    assert reused.aborted and reused.fulfilled is None and guard.incomplete


@pytest.mark.asyncio
@pytest.mark.parametrize("content_type", ["application/xhtml+xml", None])
async def test_visual_only_html_navigation_masks_public_metadata_for_accepted_mime(
        content_type):
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    headers = {"content-type": content_type} if content_type else {}
    public_html = b'<script data-csrf="public-csrf-123456"></script>'
    route = _BrowserRoute([_BrowserResponse(200, headers, public_html)],
                          context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch, visual_only=True)
    await guard.handle(route)
    assert route.fulfilled and not route.aborted
    assert b"public-csrf-123456" not in route.fulfilled["body"]

    reused = _BrowserRoute([_BrowserResponse(200, headers,
                                            public_html + b'<p>public-csrf-123456</p>')],
                           context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=reused.fetch, visual_only=True)
    await guard.handle(reused)
    assert reused.aborted and reused.fulfilled is None and guard.sensitive_resource


@pytest.mark.asyncio
@pytest.mark.parametrize("css_first", [False, True])
async def test_visual_only_browser_withholds_masked_value_reused_in_css(css_first):
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    html_route = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/html"},
                                              b'<script data-csrf="private-csrf-123456"></script>')],
                               context, _BrowserRequest(navigation=True))
    css_route = _BrowserRoute([_BrowserResponse(200, {"content-type": "text/css"},
                                             b'p::before {content:"private-csrf-123456"}')],
                              context, _BrowserRequest(url="https://example.com/style.css"))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=html_route.fetch, visual_only=True)
    for route in ([css_route, html_route] if css_first else [html_route, css_route]):
        guard.fetch_one = route.fetch
        await guard.handle(route)
    assert guard.incomplete and guard.sensitive_resource
    assert (html_route.aborted if css_first else css_route.aborted)


@pytest.mark.asyncio
async def test_visual_only_browser_preserves_charset_when_rechecking_prior_css():
    context = _BrowserContext()
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    css_route = _BrowserRoute([_BrowserResponse(
        200, {"content-type": "text/css; charset=iso-8859-1"},
        'p::before {content:"café"}'.encode("iso-8859-1"))],
        context, _BrowserRequest(url="https://example.com/style.css"))
    html_route = _BrowserRoute([_BrowserResponse(
        200, {"content-type": "text/html"},
        b'<script data-csrf="public-csrf-123456"></script>')],
        context, _BrowserRequest(navigation=True))
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=css_route.fetch, visual_only=True)
    await guard.handle(css_route)
    guard.fetch_one = html_route.fetch
    await guard.handle(html_route)
    assert css_route.fulfilled and html_route.fulfilled
    assert not css_route.aborted and not html_route.aborted
    assert not guard.incomplete
    assert b"public-csrf-123456" not in html_route.fulfilled["body"]


@pytest.mark.asyncio
async def test_browser_svg_secret_aborts_before_fulfill():
    context = _BrowserContext()
    route = _BrowserRoute([_BrowserResponse(200, {"content-type": "image/svg+xml"},
                                           b'<svg><text>password: correct-horse-battery-staple</text></svg>')],
                          context, _BrowserRequest(url="https://example.com/secret.svg"))
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    guard = BrowserRequestGuard(context, "example.com", store, fetch_one=route.fetch)
    await guard.handle(route)
    assert route.aborted and route.fulfilled is None and guard.incomplete
    assert "Chromium resource blocked: sensitive content" in store.errors


@pytest.mark.asyncio
async def test_browser_capture_without_web_socket_routing_stops_before_new_page(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path / "evidence")
    calls = []

    class Context:
        async def route(self, pattern, handler):
            calls.append("http-route")

        async def new_page(self):
            calls.append("new-page")
            raise AssertionError("page must not start without WebSocket guard")

    class Browser:
        async def new_context(self, **kwargs):
            calls.append("context")
            return Context()

        async def close(self):
            calls.append("close")

    class Playwright:
        async def __aenter__(self):
            return SimpleNamespace(chromium=SimpleNamespace(launch=lambda **kwargs:
                                   asyncio.sleep(0, result=Browser())))

        async def __aexit__(self, *args):
            pass

    class Client:
        async def browser_fetch_one(self, method, url, **kwargs):
            return _BrowserResponse(200, {"content-type": "text/html"}, b"public")

    monkeypatch.setitem(sys.modules, "playwright.async_api",
                        SimpleNamespace(async_playwright=lambda: Playwright()))
    await capture_browser("https://example.com/", store, "browser", fetcher=Client())
    assert calls == ["context", "http-route", "close"]
    assert "Chromium capture omitted: WebSocket routing unavailable" in store.errors


@pytest.mark.asyncio
@pytest.mark.parametrize("headers,body", [
    ({"content-length": "4000001"}, b""),
    ({}, b"x" * 4_000_001),
])
async def test_browser_resource_limit_aborts_before_fulfill(headers, body):
    context = _BrowserContext()
    route = _BrowserRoute([_BrowserResponse(200, headers, body)], context)
    store = EvidenceStore.__new__(EvidenceStore)
    store.errors = []
    guard = BrowserRequestGuard(context, "example.com", store,
                                fetch_one=route.fetch)
    await guard.handle(route)
    assert route.aborted
    assert route.fulfilled is None
    assert guard.incomplete
    assert store.errors == ["Chromium resource blocked: size cap"]


@pytest.mark.asyncio
async def test_browser_fetch_streams_without_content_length_or_buffer_growth():
    class Oversized(httpx.AsyncByteStream):
        def __init__(self):
            self.chunks_read = 0

        async def __aiter__(self):
            while self.chunks_read < 100:
                self.chunks_read += 1
                yield b"x" * 65_536

        async def aclose(self):
            pass

    stream = Oversized()

    def handler(request):
        assert request.url.host == "example.com"
        assert "cookie" not in request.headers
        return httpx.Response(200, stream=stream)

    async with HttpClient(root_domain="example.com", retries=0,
                          transport=httpx.MockTransport(handler)) as client:
        result = await client.browser_fetch_one("GET", "https://example.com/asset",
                                                expected_host="example.com",
                                                headers={"accept": "text/plain"},
                                                max_bytes=100_000)
    assert result.status == 200
    assert result.truncated
    assert result.body == b""
    assert stream.chunks_read == 2


@pytest.mark.asyncio
async def test_browser_fetch_keeps_redirects_manual_and_cookies_isolated():
    seen = []

    def handler(request):
        seen.append((request.url.path, request.headers.get("cookie")))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/end",
                                                "set-cookie": "session=private"})
        return httpx.Response(200, text="public")

    async with HttpClient(root_domain="example.com", retries=0,
                          transport=httpx.MockTransport(handler)) as client:
        first = await client.browser_fetch_one("GET", "https://example.com/start",
                                               expected_host="example.com")
        second = await client.browser_fetch_one("GET", "https://example.com/end",
                                                expected_host="example.com")
    assert first.status == 302
    assert first.body == b""
    assert second.status == 200
    assert seen == [("/start", None), ("/end", None)]


@pytest.mark.asyncio
async def test_browser_fetch_uses_shared_rate_limit():
    started = []

    def handler(request):
        started.append(time.monotonic())
        return httpx.Response(200, text="public")

    async with HttpClient(root_domain="example.com", retries=0, rate_per_sec=20,
                          transport=httpx.MockTransport(handler)) as client:
        await asyncio.gather(*(
            client.browser_fetch_one("GET", f"https://example.com/{index}",
                                     expected_host="example.com")
            for index in range(3)
        ))
    assert len(started) == 3
    assert all(later - earlier >= 0.04
               for earlier, later in zip(started, started[1:]))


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
async def test_token_html_skips_archive_but_attempts_visual_capture(tmp_path, monkeypatch):
    from teardown.http_client import FetchResponse
    from teardown import evidence_capture

    page = ('<html><script nonce="public-nonce-123456" '
            'data-csrf="public-csrf-123456">void 0</script></html>')
    calls = []

    class Fetcher:
        async def get(self, url, **kwargs):
            return FetchResponse(url=url, final_url=url,
                                 status=404 if url.endswith('/robots.txt') else 200,
                                 headers={"content-type": "text/html"},
                                 text="" if url.endswith('/robots.txt') else page)

    async def fake_capture(url, store, prefix, **kwargs):
        calls.append((url, kwargs))

    monkeypatch.setattr(evidence_capture, "capture_browser", fake_capture)
    store = EvidenceStore(tmp_path / "evidence")
    fetcher = Fetcher()
    await capture_host("https://example.com/", fetcher, store,
                       depth=0, max_assets=0)
    assert calls and calls[0][0] == "https://example.com/"
    assert calls[0][1]["visual_only"] is True
    assert calls[0][1]["fetcher"] is fetcher
    assert not list(store.root.rglob("server.html"))
    assert "HTML omitted for sensitive content: https://example.com/" in store.errors


@pytest.mark.asyncio
async def test_sensitive_page_with_generic_fetcher_never_creates_live_browser_client(
        tmp_path, monkeypatch):
    from teardown.http_client import FetchResponse
    from teardown import evidence_browser

    class Fetcher:
        async def get(self, url, **kwargs):
            return FetchResponse(url=url, final_url=url,
                                 status=404 if url.endswith("robots.txt") else 200,
                                 headers={"content-type": "text/html"},
                                 text='<script nonce="public-nonce-123456"></script>')

    def unexpected_client(**kwargs):
        raise AssertionError("live browser transport must not be created")

    monkeypatch.setattr(evidence_browser, "HttpClient", unexpected_client)
    store = EvidenceStore(tmp_path / "evidence")
    await capture_host("https://example.com/", Fetcher(), store, depth=0, max_assets=0)
    assert "Chromium capture omitted: browser fetch unavailable" in store.errors
    assert not list(store.root.rglob("*.png"))


@pytest.mark.asyncio
async def test_visual_only_page_consumes_crawl_page_budget(tmp_path, monkeypatch):
    from teardown import evidence_capture
    from teardown.http_client import FetchResponse

    visited = []
    captures = []

    class Fetcher:
        async def get(self, url, **kwargs):
            visited.append(url)
            if url.endswith("/robots.txt"):
                return FetchResponse(url=url, final_url=url, status=404, headers={}, text="")
            if url.endswith("/about"):
                page = '<p>token="private-value-123456"</p>'
            elif url.endswith("/contact"):
                page = "<p>Contact</p>"
            else:
                page = '<a href="/about">About</a><a href="/contact">Contact</a>'
            return FetchResponse(url=url, final_url=url, status=200,
                                 headers={"content-type": "text/html"}, text=page)

    async def fake_capture(url, store, prefix, **kwargs):
        captures.append((url, prefix, kwargs.get("visual_only", False)))

    monkeypatch.setattr(evidence_capture, "capture_browser", fake_capture)
    store = EvidenceStore(tmp_path / "evidence")
    crawl = await capture_host("https://example.com/", Fetcher(), store,
                               max_pages=2, max_assets=0)

    assert [url for url, _, _ in captures] == [
        "https://example.com/", "https://example.com/about"]
    assert captures[1][2] is True
    assert "https://example.com/contact" not in visited
    assert [page["url"] for page in crawl["pages"]] == ["https://example.com/"]


@pytest.mark.asyncio
async def test_visual_capture_status_is_visible_in_manifest_report_and_cli(tmp_path, monkeypatch):
    from teardown.http_client import FetchResponse
    from teardown import evidence_capture

    page = '<html><script nonce="public-nonce-123456">void 0</script></html>'

    class Fetcher:
        async def get(self, url, **kwargs):
            return FetchResponse(url=url, final_url=url,
                                 status=404 if url.endswith('/robots.txt') else 200,
                                 headers={"content-type": "text/html"},
                                 text="" if url.endswith('/robots.txt') else page)

    async def fake_capture(url, store, prefix, **kwargs):
        for filename in ("desktop.png", "mobile.png", "page.pdf"):
            store.save_bytes(f"{prefix}/{filename}", b"visual", sanitize=False)

    monkeypatch.setattr(evidence_capture, "capture_browser", fake_capture)
    store = EvidenceStore(tmp_path / "evidence")
    await capture_host("https://example.com/", Fetcher(), store, depth=0, max_assets=0)
    info = store.finalize()
    status = {"state": "saved", "files": 3, "reason": ""}
    assert json.loads((store.root / "manifest.json").read_text())["visual_captures"]["example.com"] == status
    assert info.visual_captures["example.com"] == status
    result = ScanResult(root_domain="example.com", evidence=info)
    assert "Visual capture: saved for example.com" in render_markdown(result)
    stream = StringIO()
    CliReporter(stream=stream).summary(result)
    assert "Visual capture" in stream.getvalue()
    assert "1/1 hosts" in stream.getvalue()


@pytest.mark.asyncio
async def test_visual_capture_omission_reason_is_visible_without_secrets(tmp_path, monkeypatch):
    from teardown.http_client import FetchResponse
    from teardown import evidence_capture

    class Fetcher:
        async def get(self, url, **kwargs):
            return FetchResponse(url=url, final_url=url, status=200,
                                 headers={"content-type": "text/html"},
                                 text='<script nonce="public-nonce-123456"></script>')

    async def fake_capture(url, store, prefix, **kwargs):
        store.errors.append("Browser artifacts omitted for sensitive frame: example.com")

    monkeypatch.setattr(evidence_capture, "capture_browser", fake_capture)
    store = EvidenceStore(tmp_path / "evidence")
    await capture_host("https://example.com/", Fetcher(), store, depth=0, max_assets=0)
    info = store.finalize()
    status = info.visual_captures["example.com"]
    assert status["state"] == "withheld-sensitive"
    assert status["reason"] == "Browser artifacts omitted for sensitive frame: example.com"
    assert status == json.loads((store.root / "manifest.json").read_text())["visual_captures"]["example.com"]
    result = ScanResult(root_domain="example.com", evidence=info)
    assert status["reason"] in render_markdown(result)
    stream = StringIO()
    CliReporter(stream=stream).summary(result)
    assert status["reason"] in stream.getvalue()


@pytest.mark.asyncio
async def test_capture_host_uses_redirect_destination_for_relative_references(tmp_path):
    from teardown.http_client import FetchResponse

    class Fetcher:
        def __init__(self):
            self.calls = []

        async def get(self, url, **kwargs):
            self.calls.append(url)
            if url.endswith("/robots.txt"):
                return FetchResponse(url=url, final_url=url, status=404)
            if url == "https://example.com/start":
                return FetchResponse(url=url, final_url="https://example.com/dir/home",
                                     status=200, headers={"content-type": "text/html"},
                                     text='<a href="child">Child</a><script src="app.js"></script>')
            return FetchResponse(url=url, final_url=url, status=200,
                                 headers={"content-type": "text/html"}, text="<h1>Public</h1>")

    fetcher = Fetcher()
    store = EvidenceStore(tmp_path / "evidence")
    crawl = await capture_host("https://example.com/start", fetcher, store, browser=False)
    assert crawl["pages"][0]["url"] == "https://example.com/dir/home"
    assert "https://example.com/dir/child" in fetcher.calls
    assert "https://example.com/dir/app.js" in fetcher.calls
    assert "https://example.com/child" not in fetcher.calls
    identifiers_path = crawl["pages"][0]["path"].replace("server.html", "identifiers.json")
    identifiers = json.loads((store.root / identifiers_path).read_text())
    assert identifiers["source_url"] == "https://example.com/dir/home"
    assert identifiers["links"] == ["https://example.com/dir/child"]


@pytest.mark.asyncio
async def test_capture_host_never_sends_cookies_from_initial_or_crawl_hops(tmp_path):
    seen = []

    def handler(request):
        seen.append((request.url.path, request.headers.get("cookie")))
        path = request.url.path
        if path == "/":
            return httpx.Response(200, text='<a href="/about">About</a>'
                                  '<script src="/app.js"></script>',
                                  headers={"content-type": "text/html",
                                           "set-cookie": "initial=secret; Path=/"})
        if path == "/robots.txt":
            return httpx.Response(302, headers={"location": "/robots-final",
                                                "set-cookie": "robots=secret; Path=/"})
        if path == "/robots-final":
            return httpx.Response(200, text="User-agent: *\nAllow: /",
                                  headers={"content-type": "text/plain"})
        if path == "/about":
            return httpx.Response(200, text="<h1>About</h1>",
                                  headers={"content-type": "text/html",
                                           "set-cookie": "linked=secret; Path=/"})
        if path == "/app.js":
            return httpx.Response(302, headers={"location": "/assets/app.js",
                                                "set-cookie": "asset=secret; Path=/"})
        if path == "/assets/app.js":
            return httpx.Response(200, text="console.log('public')",
                                  headers={"content-type": "application/javascript"})
        return httpx.Response(404)

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        initial = await client.get("https://example.com/")
        await capture_host("https://example.com/", client, store,
                           browser=False, initial_response=initial)
    assert seen[0] == ("/", None)
    assert {path for path, _ in seen} >= {
        "/robots.txt", "/robots-final", "/about", "/app.js", "/assets/app.js"}
    assert all(cookie is None for _, cookie in seen)
    store.finalize()
    assert b"Cookie:" not in (store.root / "responses.warc").read_bytes()


@pytest.mark.asyncio
@pytest.mark.parametrize("with_evidence", [False, True])
async def test_evidence_http_requests_do_not_reuse_response_cookies(tmp_path, with_evidence):
    seen = []

    def handler(request):
        seen.append(request.headers.get("cookie"))
        if request.url.path == "/first":
            return httpx.Response(200, text="public",
                                  headers={"set-cookie": "session=private; Path=/"})
        return httpx.Response(200, text="public")

    store = EvidenceStore(tmp_path / "evidence") if with_evidence else None
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        await client.get("https://example.com/first")
        await client.get("https://example.com/second", cookie_free=False)
    assert seen == [None, None if with_evidence else "session=private"]


@pytest.mark.asyncio
@pytest.mark.parametrize("request_kwargs", [
    {"headers": {"Cookie": "session=private"}},
    {"headers": {"Authorization": "Bearer abcdefghijklmnop"}},
    {"headers": {"X-API-Key": "private"}},
    {"cookies": {"session": "private"}},
    {"auth": ("user", "private")},
])
async def test_evidence_http_rejects_explicit_credentials_before_network(
        tmp_path, request_kwargs):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, text="unexpected")

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        response = await client.get("https://example.com/", **request_kwargs)
    assert response.status is None
    assert response.error == "credential-bearing request blocked"
    assert seen == []


@pytest.mark.asyncio
async def test_evidence_isolated_clients_do_not_close_shared_transport(tmp_path):
    class ClosingTransport(httpx.AsyncBaseTransport):
        def __init__(self):
            self.closed = False
            self.close_calls = 0
            self.paths = []

        async def handle_async_request(self, request):
            if self.closed:
                raise RuntimeError("transport already closed")
            self.paths.append(request.url.path)
            return httpx.Response(200, text="public")

        async def aclose(self):
            self.closed = True
            self.close_calls += 1

    transport = ClosingTransport()
    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=transport) as client:
        first = await client.get("https://example.com/first")
        second = await client.get("https://example.com/second")
        browser = await client.browser_fetch_one("GET", "https://example.com/third",
                                                 expected_host="example.com")
        assert not transport.closed
    assert [first.status, second.status, browser.status] == [200, 200, 200]
    assert transport.paths == ["/first", "/second", "/third"]
    assert transport.close_calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("asset_path", ["/app.js.map", "/app.js"])
async def test_capture_host_no_artifacts_excludes_linked_map_copy(tmp_path, asset_path):
    from teardown.http_client import FetchResponse

    map_body = '{"version":3,"sources":["private-source.ts"],"mappings":"AAAA"}'

    class Fetcher:
        async def get(self, url, **kwargs):
            if url.endswith(("/app.js.map", "/app.js")):
                return FetchResponse(url=url, final_url="https://example.com/app.js.map", status=200,
                                     headers={"content-type": "application/json"}, text=map_body)
            if url.endswith("/robots.txt"):
                return FetchResponse(url=url, final_url=url, status=404)
            return FetchResponse(url=url, final_url=url, status=200,
                                 headers={"content-type": "text/html"},
                                 text=f'<script src="{asset_path}"></script>')

    store = EvidenceStore(tmp_path / "evidence", include_source_maps=False)
    await capture_host("https://example.com/", Fetcher(), store, browser=False)
    store.finalize()
    assert any(item["state"] == "omitted-no-artifacts" and
               item["source_url"] == "https://example.com/app.js.map" for item in store.files)
    assert all(map_body.encode() not in path.read_bytes()
               for path in (store.root / "hosts/example.com/assets").glob("*.txt"))
    with zipfile.ZipFile(store.root / "bundle.zip") as archive:
        assert all(map_body.encode() not in archive.read(name) for name in archive.namelist())


@pytest.mark.asyncio
async def test_crawl_follows_safe_base_and_keeps_scope_guards(tmp_path):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /docs/blocked")
        if request.url.path == "/start":
            return httpx.Response(200, text=(
                '<base href="/docs/"><a href="guide">Guide</a>'
                '<a href="blocked">Blocked</a><a href="secret?token=x">Secret</a>'
                '<img src="logo.png">'), headers={"content-type": "text/html"})
        return httpx.Response(200, text="public", headers={"content-type": "text/html"})

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        crawl = await capture_host("https://example.com/start", client, store,
                                   browser=False, max_pages=2)
    assert [page["url"] for page in crawl["pages"]] == [
        "https://example.com/start", "https://example.com/docs/guide"]
    assert "https://example.com/docs/logo.png" in seen
    assert not any("/docs/blocked" in url or "token=x" in url for url in seen)


@pytest.mark.asyncio
@pytest.mark.parametrize("asset_path", ["/app.js.map", "/app.js"])
async def test_no_artifacts_omits_source_map_body_after_same_host_redirect(tmp_path, asset_path):
    map_body = b'{"version":3,"sources":["private.ts"],"mappings":"AAAA"}'

    def handler(request):
        if request.url.path == "/":
            return httpx.Response(200, text=f'<script src="{asset_path}"></script>',
                                  headers={"content-type": "text/html"})
        if request.url.path == "/app.js":
            return httpx.Response(302, headers={"location": "/app.js.map"})
        if request.url.path == "/app.js.map":
            return httpx.Response(302, headers={"location": "/plain"})
        if request.url.path == "/plain":
            return httpx.Response(200, content=map_body,
                                  headers={"content-type": "application/json"})
        return httpx.Response(404)

    store = EvidenceStore(tmp_path / "evidence", include_source_maps=False)
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        await capture_host("https://example.com/", client, store, browser=False)
    store.finalize()
    redirect_entries = [entry for entry in store.responses
                        if entry["url"].endswith(("/app.js.map", "/plain"))]
    assert [entry["body_state"] for entry in redirect_entries] == ["omitted-no-artifacts"] * 2
    assert map_body not in (store.root / "responses.warc").read_bytes()
    assert all(map_body not in path.read_bytes()
               for path in (store.root / "hosts/example.com/assets").glob("*.txt"))


@pytest.mark.asyncio
async def test_capture_host_rejects_unsafe_redirect_destination(tmp_path):
    from teardown.http_client import FetchResponse

    class Fetcher:
        async def get(self, url, **kwargs):
            if url.endswith("/robots.txt"):
                return FetchResponse(url=url, final_url=url, status=404)
            return FetchResponse(url=url, final_url="https://example.com/dir/home?token=private",
                                 status=200, headers={"content-type": "text/html"},
                                 text="<h1>Do not retain</h1>")

    store = EvidenceStore(tmp_path / "evidence")
    crawl = await capture_host("https://example.com/start", Fetcher(), store, browser=False)
    assert crawl["pages"] == []
    assert not list((store.root / "hosts/example.com/pages").glob("**/server.html"))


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
@pytest.mark.parametrize("markup,source", [
    ('<a href="/about">About</a>', "/about"),
    ('<script src="/app.js"></script>', "/app.js"),
])
@pytest.mark.parametrize("destination", [
    "/callback?code=private-code&state=private-state",
    "https://user:password@example.com/callback",
])
async def test_crawl_redirect_never_requests_sensitive_destination(
        tmp_path, markup, source, destination):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.path == "/":
            return httpx.Response(200, text=markup,
                                  headers={"content-type": "text/html"})
        if request.url.path == source:
            return httpx.Response(302, headers={"location": destination})
        return httpx.Response(404)

    store = EvidenceStore(tmp_path / "evidence")
    async with HttpClient(root_domain="example.com", retries=0, evidence_sink=store,
                          transport=httpx.MockTransport(handler)) as client:
        await capture_host("https://example.com/", client, store, browser=False)
    assert f"https://example.com{source}" in seen
    assert not any("/callback" in request for request in seen)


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
