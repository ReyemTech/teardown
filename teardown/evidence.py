"""Private, bounded and explicitly sanitized evidence bundles."""

from __future__ import annotations

import hashlib
import html
import io
import json
import os
import re
import codecs
import zipfile
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .artifacts import MAX_ARTIFACT_BYTES
from .models import EvidenceInfo
from .safety import is_sensitive_name, safe_headers, safe_url

_SENSITIVE_BODY = re.compile(rb"(?i)(?:api[_-]?key|secret|token|password|authorization|bearer|private[_-]?key|session[_-]?id|code|state|ticket|assertion|samlresponse|nonce|csrf)\s*[=:]\s*[^\s,;<>]{4,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")
_QUOTED_CREDENTIAL = re.compile(
    rb"(?i)[\"'](?:api[_-]?key|(?:client|private)[_-]?secret|secret|"
    rb"(?:access|refresh|id)[_-]?token|token|password|authorization|"
    rb"private[_-]?key|session[_-]?id|credential)[\"']\s*[:=]\s*"
    rb"(?:[\"'][^\"']+[\"']|[^\s,;<>\"']{4,})"
)
_KNOWN_TOKENS = re.compile(rb"\b(?:sk_(?:live|test)_[A-Za-z0-9]{8,}|rk_(?:live|test)_[A-Za-z0-9]{8,}|phc_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b")
_BEARER = re.compile(rb"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{8,}")
_URI_PASSWORD = re.compile(rb"(?i)(?:\b[a-z][a-z0-9+.-]*:)?//[^\s/@<>\"'`]*:[^\s/@<>\"'`]+@")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source_map_path(value: str) -> bool:
    return urlsplit(value).path.lower().endswith(".map")


_TEXT_SUFFIXES = {".css", ".html", ".htm", ".js", ".json", ".map", ".mhtml",
                  ".svg", ".txt", ".xml"}
_MAX_JSON_INSPECTION_BYTES = 2_000_000
_MAX_JSON_INSPECTION_NODES = 20_000
_MAX_JSON_INSPECTION_CHARS = 1_000_000
_MAX_ENTITY_PASSES = 4
_MAX_ENTITY_INSPECTION_BYTES = 8_000_000
_ENTITY_CANDIDATE = re.compile(r"&(?:\#[xX][0-9a-fA-F]+|\#[0-9]+|[a-zA-Z][a-zA-Z0-9]+);?")
_CREDENTIAL_AUTOCOMPLETE = {"current-password", "new-password", "one-time-code"}
_PUBLIC_VISUAL_TAG = re.compile(rb"<(?:script|style|meta)\b(?:\"[^\"]*\"|'[^']*'|[^'\">])*>", re.I | re.S)
_PUBLIC_VISUAL_B64 = rb"[A-Za-z0-9_+./-]{8,256}={0,2}"
_PUBLIC_VISUAL_VALUE = (rb"(?:\"" + _PUBLIC_VISUAL_B64 + rb"\"|'" + _PUBLIC_VISUAL_B64
                        + rb"'|" + _PUBLIC_VISUAL_B64 + rb"(?=[\s>]))")
_NONCE_ATTRIBUTE = re.compile(rb"\snonce\s*=\s*" + _PUBLIC_VISUAL_VALUE, re.I)
_CSRF_ATTRIBUTE = re.compile(rb"\sdata-csrf\s*=\s*" + _PUBLIC_VISUAL_VALUE, re.I)
_CSRF_META_NAME = re.compile(rb"\sname\s*=\s*(?:\"csrf-token\"|'csrf-token')", re.I)
_CONTENT_ATTRIBUTE = re.compile(rb"\scontent\s*=\s*" + _PUBLIC_VISUAL_VALUE, re.I)
_MAX_MASKED_VISUAL_VALUES = 64
_JS_HIGH_RISK_ASSIGNMENT = re.compile(
    rb"(?i)(?:api[_-]?key|(?:client|private)[_-]?secret|secret|password|"
    rb"authorization|bearer|private[_-]?key|session[_-]?id|credential|nonce)\s*[:=]\s*"
    rb"[^\s,;<>]{4,}"
)
# Screen long numeric-looking auth values without depending on JavaScript number grammar.
_JS_NUMERIC_START = rb"(?P<numeric>[+-]?(?:[0-9]|\.[0-9]))"
_JS_NUMERIC_TOKEN_CHARS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.$"
# Template literals may span lines and contain escaped backticks. Treat a
# direct auth-field assignment to one as sensitive before Chromium executes it.
_JS_TEMPLATE_LITERAL = rb"`(?:\\[\s\S]|[^`\\]){4,}`"
_JS_VISUAL_LITERAL = (
    rb"(?:\"[^\"\r\n]{4,}\"|'[^'\r\n]{4,}'|" + _JS_TEMPLATE_LITERAL + rb"|"
    + _JS_NUMERIC_START + rb")"
)
# Grouping parentheses and comments may precede a literal without changing its value.
_JS_VISUAL_GAP = rb"(?:\s|/\*(?:[^*]|\*(?!/))*\*/|//[^\r\n]*(?:\r\n|\r|\n))*"
_JS_VISUAL_VALUE = _JS_VISUAL_GAP + rb"(?:\(" + _JS_VISUAL_GAP + rb")*" + _JS_VISUAL_LITERAL
_JS_LITERAL_TOKEN = re.compile(
    rb"(?i)(?:token|(?:access|refresh|id)[_-]?token|csrf|nonce|ticket|assertion|"
    rb"samlresponse)\s*[:=]" + _JS_VISUAL_VALUE
)
_JS_AUTH_FLOW_LITERAL = re.compile(
    rb"(?i)(?:(?<![A-Za-z0-9_$])(?:code|state)|"
    rb"(?:auth|oauth|authorization|login|sso|session|access|verification|"
    rb"mfa|otp|reset|onetime|recovery|oidc|saml|refresh)[_-]?(?:code|state))"
    rb"\s*[:=]" + _JS_VISUAL_VALUE
)
_JS_JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")


class _CredentialInputParser(HTMLParser):
    """Screen populated credential inputs without retaining their values."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "input":
            return
        populated = any(key == "value" and bool(value) for key, value in attrs)
        sensitive = any((key == "type" and (value or "").lower() == "password")
                        or (key in {"name", "id"} and is_sensitive_name(value or ""))
                        or (key == "autocomplete" and bool(
                            _CREDENTIAL_AUTOCOMPLETE.intersection((value or "").lower().split())))
                        for key, value in attrs)
        self.found |= populated and sensitive

    handle_startendtag = handle_starttag


def _has_populated_credential_input(text: str) -> bool:
    if not re.search(r"<input\b", text, re.I):
        return False
    parser = _CredentialInputParser()
    try:
        parser.feed(text)
        parser.close()
    except (ValueError, AssertionError):
        return True
    return parser.found


def _text_encoding(data: bytes, content_type: str) -> str | None:
    for marker, encoding in ((codecs.BOM_UTF32_LE, "utf-32"),
                             (codecs.BOM_UTF32_BE, "utf-32"),
                             (codecs.BOM_UTF16_LE, "utf-16"),
                             (codecs.BOM_UTF16_BE, "utf-16"),
                             (codecs.BOM_UTF8, "utf-8-sig")):
        if data.startswith(marker):
            return encoding
    match = re.search(r"(?:^|;)\s*charset\s*=\s*[\"']?([a-zA-Z0-9._-]+)",
                      content_type, re.I)
    return match.group(1) if match else None


def _normalize_entities(text: str) -> str | None:
    """Decode bounded entity layers; None means the text cannot be screened fully."""
    for _ in range(_MAX_ENTITY_PASSES):
        if "&" not in text:
            return text
        decoded = html.unescape(text)
        if decoded == text:
            return text
        if len(decoded.encode("utf-8")) > _MAX_ENTITY_INSPECTION_BYTES:
            return None
        text = decoded
    return None if _ENTITY_CANDIDATE.search(text) else text


def contains_secret(data: bytes, *, content_type: str = "", text_hint: bool = False,
                    source_map: bool = False, outcome: list[str] | None = None) -> bool:
    def uninspectable(reason: str) -> bool:
        if outcome is not None:
            outcome.append(reason)
        return True

    if (_SENSITIVE_BODY.search(data) or _QUOTED_CREDENTIAL.search(data)
            or _KNOWN_TOKENS.search(data) or _BEARER.search(data)
            or _URI_PASSWORD.search(data)):
        return True
    nul_present = b"\x00" in data
    textual = (text_hint or content_type.lower().startswith("text/")
               or any(word in content_type.lower() for word in
                      ("json", "javascript", "xml", "svg")))
    encoding = _text_encoding(data, content_type)
    if len(data) > _MAX_ENTITY_INSPECTION_BYTES:
        if source_map or textual or nul_present or encoding is not None:
            return uninspectable("omitted-inspection-budget")
        return False
    if nul_present and encoding is None:
        # An undeclared binary-looking body could be UTF-16 without a BOM.
        return uninspectable("omitted-uninspected")
    try:
        decoded = data.decode(encoding or "utf-8", errors="strict")
    except (LookupError, UnicodeError):
        if source_map or textual or encoding is not None:
            return uninspectable("omitted-uninspected")
        return False
    if "\x00" in decoded:
        return uninspectable("omitted-uninspected")
    normalized_text = _normalize_entities(decoded)
    if normalized_text is None:
        return uninspectable("omitted-inspection-budget")
    if _has_populated_credential_input(normalized_text):
        return True
    normalized = normalized_text.encode("utf-8")
    if (_SENSITIVE_BODY.search(normalized) or _QUOTED_CREDENTIAL.search(normalized)
            or _KNOWN_TOKENS.search(normalized) or _BEARER.search(normalized)
            or _URI_PASSWORD.search(normalized)):
        return True
    from .collectors.html_js import detect_secret_leaks

    def secret_text(value: str) -> bool:
        value = _normalize_entities(value)
        if value is None:
            return uninspectable("omitted-inspection-budget")
        encoded = value.encode("utf-8")
        return bool(_SENSITIVE_BODY.search(encoded) or _QUOTED_CREDENTIAL.search(encoded)
                    or _KNOWN_TOKENS.search(encoded) or _BEARER.search(encoded)
                    or _URI_PASSWORD.search(encoded)
                    or any(leak.type not in {"ga_measurement_id", "stripe_pk"}
                           for leak in detect_secret_leaks(value, "")))

    if secret_text(normalized_text):
        return True
    if source_map or decoded.lstrip().startswith(("{", "[")):
        max_json_bytes = MAX_ARTIFACT_BYTES if source_map else _MAX_JSON_INSPECTION_BYTES
        max_json_chars = MAX_ARTIFACT_BYTES if source_map else _MAX_JSON_INSPECTION_CHARS
        if len(data) > max_json_bytes:
            return uninspectable("omitted-inspection-budget")
        try:
            parsed = json.loads(decoded)
        except (ValueError, RecursionError, MemoryError):
            return uninspectable("omitted-uninspected") if source_map else False
        pending = [parsed]
        nodes = 0
        characters = 0
        while pending:
            item = pending.pop()
            nodes += 1
            if nodes > _MAX_JSON_INSPECTION_NODES:
                return uninspectable("omitted-inspection-budget")
            if isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
            elif isinstance(item, str):
                characters += len(item)
                if characters > max_json_chars:
                    return uninspectable("omitted-inspection-budget")
                if secret_text(item):
                    return True
    return False


def _long_numeric_looking(data: bytes, start: int) -> bool:
    """Count only the token; operators end it except an exponent sign."""
    for index in range(start, min(start + 4, len(data))):
        char = data[index]
        if char in _JS_NUMERIC_TOKEN_CHARS:
            continue
        if char in b"+-" and (index == start or data[index - 1] in b"eE"):
            continue
        return False
    return len(data) - start >= 4


def mask_public_visual_metadata(data: bytes, *, removed_values: set[bytes] | None = None) -> bytes:
    """Replace only allowlisted HTML metadata before visual rendering."""
    def mask_attribute(match: re.Match[bytes], replacement: bytes) -> bytes:
        value = match.group().split(b"=", 1)[1].strip().strip(b"\"'")
        if contains_secret(value):
            return match.group()
        if removed_values is not None:
            removed_values.add(value)
            if len(removed_values) > _MAX_MASKED_VISUAL_VALUES:
                raise ValueError("masked visual metadata budget exceeded")
        return replacement

    def mask_public_metadata(match: re.Match[bytes]) -> bytes:
        tag = match.group()
        name = tag[1:].split(None, 1)[0].split(b">", 1)[0].lower()
        if name in {b"script", b"style"}:
            tag = _NONCE_ATTRIBUTE.sub(lambda item: mask_attribute(
                item, b' data-teardown-public="omitted"'), tag)
        if name == b"script":
            tag = _CSRF_ATTRIBUTE.sub(lambda item: mask_attribute(
                item, b' data-teardown-public="omitted"'), tag)
        if name == b"meta" and _CSRF_META_NAME.search(tag):
            tag = _CONTENT_ATTRIBUTE.sub(lambda item: mask_attribute(
                item, b' content="omitted"'), tag)
        return tag

    return _PUBLIC_VISUAL_TAG.sub(mask_public_metadata, data)


def exposes_masked_visual_metadata(data: bytes, values: set[bytes], *,
                                   content_type: str = "") -> bool:
    """Fail closed if a removed value remains in bounded renderable material."""
    if not values:
        return False
    if len(data) > _MAX_ENTITY_INSPECTION_BYTES:
        return True
    try:
        decoded = data.decode(_text_encoding(data, content_type) or "utf-8", errors="strict")
    except (LookupError, UnicodeError):
        return True
    normalized = _normalize_entities(decoded)
    if normalized is None:
        return True
    return any(value.decode("ascii") in normalized for value in values)


def contains_visual_secret(data: bytes, *, content_type: str = "") -> bool:
    """Screen in-memory HTML for visual capture without relaxing archive screening."""
    if "javascript" in content_type.lower():
        if len(data) > 4_000_000:
            return True
        try:
            text = data.decode(_text_encoding(data, content_type) or "utf-8", errors="strict")
        except (LookupError, UnicodeError):
            return True
        if "\x00" in text:
            return True
        normalized = text.encode("utf-8")
        if (_QUOTED_CREDENTIAL.search(normalized) or _KNOWN_TOKENS.search(normalized)
                or _BEARER.search(normalized) or _URI_PASSWORD.search(normalized)
                or _JS_HIGH_RISK_ASSIGNMENT.search(normalized)
                or _JS_JWT.search(normalized)):
            return True
        for pattern in (_JS_LITERAL_TOKEN, _JS_AUTH_FLOW_LITERAL):
            for match in pattern.finditer(normalized):
                numeric_start = match.start("numeric")
                if numeric_start < 0 or _long_numeric_looking(normalized, numeric_start):
                    return True
        from .collectors.html_js import detect_secret_leaks
        return any(leak.type not in {"ga_measurement_id", "stripe_pk"}
                   for leak in detect_secret_leaks(text, ""))
    if "html" not in content_type.lower():
        return contains_secret(data, content_type=content_type)

    removed_values: set[bytes] = set()
    try:
        screened = mask_public_visual_metadata(data, removed_values=removed_values)
    except ValueError:
        return True
    return (exposes_masked_visual_metadata(screened, removed_values,
                                           content_type=content_type)
            or contains_secret(screened, content_type=content_type))


def timestamp_request(sha256_hex: str) -> bytes:
    """Build an offline RFC 3161 TimeStampReq for a manifest digest."""
    digest = bytes.fromhex(sha256_hex)
    if len(digest) != 32:
        raise ValueError("SHA-256 digest required")
    return (bytes.fromhex("30390201013031300d060960864801650304020105000420")
            + digest + bytes.fromhex("0101ff"))


class EvidenceStore:
    """One scan's evidence. Every saved byte participates in the budget."""

    def __init__(self, root: Path, max_bytes: int = 100_000_000,
                 include_source_maps: bool = True) -> None:
        if max_bytes < 1_000_000:
            raise ValueError("evidence budget must be at least 1 MB")
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        self.max_bytes = max_bytes
        self.payload_limit = max_bytes - max(65_536, max_bytes // 20)
        self.include_source_maps = include_source_maps
        self.used_bytes = 0
        self.files: list[dict[str, Any]] = []
        self.responses: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.visual_captures: dict[str, dict[str, str | int]] = {}
        self.omitted_count = 0
        self.unlisted_response_count = 0
        self._warc = io.BytesIO()
        self._warc_bytes = 0
        self.captured_at = datetime.now(timezone.utc).isoformat()

    def note_visual_capture(self, host: str, *, attempted: bool, enabled: bool) -> None:
        """Summarize retained visual files for one host without exposing page data."""
        prefix = f"hosts/{host}/pages/"
        visual_names = {"desktop.png", "mobile.png", "page.pdf"}
        visual_files = [item for item in self.files
                        if item["path"].startswith(prefix)
                        and Path(item["path"]).name in visual_names]
        paths = [item["path"] for item in visual_files if item["state"] == "stored"]
        omissions = [item for item in visual_files if item["state"] != "stored"]
        by_page: dict[str, set[str]] = {}
        for path in paths:
            by_page.setdefault(str(Path(path).parent), set()).add(Path(path).name)
        issues = [error for error in self.errors
                  if (error.endswith(f": {host}") and error.startswith("Browser artifacts omitted"))
                  or error.startswith(f"Chromium capture failed for {host}:")
                  or error.startswith(f"Playwright unavailable for {host}:")
                  or error == f"Visual files removed to fit ZIP byte budget: {host}"]
        zip_budget_issue = f"Visual files removed to fit ZIP byte budget: {host}"
        file_budget_omission = any(item["state"] == "omitted-budget" for item in omissions)
        if not enabled:
            state, reason = "disabled", "browser capture disabled"
        elif (by_page and not issues and not omissions
              and all(names == visual_names for names in by_page.values())):
            state, reason = "saved", ""
        elif paths:
            state = "partial"
            if zip_budget_issue in issues:
                reason = zip_budget_issue
            elif file_budget_omission:
                reason = "some visual files omitted by byte budget"
            else:
                reason = issues[-1] if issues else "some visual files were withheld"
        elif not attempted:
            state, reason = "omitted", "no eligible HTML page"
        else:
            if issues:
                reason = issues[-1]
            elif file_budget_omission:
                reason = "visual files omitted by byte budget"
            else:
                reason = "browser capture withheld"
            if (reason.startswith("Visual files removed to fit ZIP byte budget")
                    or reason == "visual files omitted by byte budget"):
                state = "omitted-budget"
            elif any(word in reason for word in ("sensitive", "credential")):
                state = "withheld-sensitive"
            elif "unavailable" in reason:
                state = "unavailable"
            elif issues:
                state = "failed"
            else:
                state = "omitted"
        self.visual_captures[host] = {"state": state, "files": len(paths), "reason": reason}

    def save_bytes(self, name: str, data: bytes, *, source_url: str | None = None,
                   sanitize: bool = True, safety_note: str | None = None) -> str | None:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError("unsafe evidence filename")
        original_hash = _sha(data)
        source_map = any(_source_map_path(candidate) for candidate in (name, source_url or ""))
        if source_map and (not self.include_source_maps or len(data) > MAX_ARTIFACT_BYTES):
            state = ("omitted-no-artifacts" if not self.include_source_maps
                     else "omitted-artifact-size")
            self.omitted_count += 1
            self.files.append({"path": name, "source_url": (safe_url(source_url) or "")[:2048],
                               "raw_sha256": original_hash, "state": state})
            return None
        outcome: list[str] = []
        if sanitize and contains_secret(data, text_hint=path.suffix.lower() in _TEXT_SUFFIXES,
                                        source_map=source_map, outcome=outcome):
            self.omitted_count += 1
            self.files.append({"path": name, "source_url": (safe_url(source_url) or "")[:2048],
                               "raw_sha256": original_hash,
                               "state": outcome[0] if outcome else "omitted-sensitive"})
            return None
        reserved = 0 if name == "responses.warc" else self._warc_bytes
        if len(data) + self.used_bytes + reserved > self.payload_limit:
            self.omitted_count += 1
            self.files.append({"path": name, "source_url": (safe_url(source_url) or "")[:2048],
                               "raw_sha256": original_hash, "state": "omitted-budget"})
            return None
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(data)
        os.chmod(target, 0o600)
        self.used_bytes += len(data)
        self.files.append({"path": name, "source_url": (safe_url(source_url) or "")[:2048],
                           "sha256": _sha(data), "raw_sha256": original_hash,
                           "size": len(data), "state": "stored",
                           "safety_note": safety_note or "pattern-screened"})
        return name

    def omit_file(self, name: str, *, source_url: str | None = None,
                  state: str = "omitted-visual-only") -> None:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError("unsafe evidence filename")
        self.files.append({"path": name, "source_url": (safe_url(source_url) or "")[:2048],
                           "state": state})
        self.omitted_count += 1

    def record_http(self, url: str, method: str, status: int, headers: dict[str, str],
                    raw_body: bytes, *, truncated: bool = False,
                    request_headers: dict[str, str] | None = None,
                    inspected_body: bytes | None = None,
                    inspection_complete: bool | None = None,
                    source_map_chain: bool = False) -> None:
        """Record one fetched redirect or terminal response, without secrets."""
        safe = safe_url(url) or ""
        if len(self.responses) >= min(1000, self.max_bytes // 10_000):
            self.unlisted_response_count += 1
            self.omitted_count += 1
            return
        if method.upper() not in {"GET", "HEAD"}:
            self.record_omission(url, method, status, "omitted-non-get-head")
            return
        if not self.include_source_maps and (source_map_chain or _source_map_path(safe)):
            self.omitted_count += 1
            self.responses.append({"url": safe, "method": method, "status": status,
                                   "raw_sha256": _sha(raw_body),
                                   "body_state": "omitted-no-artifacts"})
            return
        safe = safe[:2048]
        header_items = list(headers.items())
        headers_truncated = len(header_items) > 20 or any(len(str(v)) > 200 for _, v in header_items)
        clean_headers = safe_headers({str(k).lower()[:80]: str(v)[:200]
                                      for k, v in header_items[:20]})
        encoded = bool(clean_headers.get("content-encoding"))
        if inspection_complete is None:
            inspection_complete = not encoded and not truncated
        if inspected_body is None and not encoded:
            inspected_body = raw_body
        content_type = clean_headers.get("content-type", "")
        source_map = source_map_chain or _source_map_path(safe)
        oversized_map = (source_map
                         and (len(raw_body) > MAX_ARTIFACT_BYTES
                              or (inspected_body is not None
                                  and len(inspected_body) > MAX_ARTIFACT_BYTES)))
        outcome: list[str] = []
        sensitive = (not oversized_map and not encoded
                     and contains_secret(raw_body, content_type=content_type,
                                         source_map=source_map, outcome=outcome))
        if (not oversized_map and not sensitive and inspected_body is not None
                and (encoded or inspected_body != raw_body)):
            sensitive = contains_secret(inspected_body, content_type=content_type,
                                        source_map=source_map, outcome=outcome)
        state = ((outcome[0] if outcome else "omitted-sensitive") if sensitive else
                 "omitted-artifact-size" if oversized_map else
                 "omitted-truncated" if truncated else
                 "omitted-uninspected" if not inspection_complete else "stored")
        body = raw_body if state == "stored" else b""
        if len(body) + self.used_bytes + self._warc_bytes + 2048 > self.payload_limit:
            body = b""
            state = "omitted-budget"
        entry = {"url": safe, "method": method, "status": status,
                 "headers": clean_headers, "raw_sha256": _sha(raw_body),
                 "stored_sha256": _sha(body) if body else None,
                 "body_state": state, "raw_size": len(raw_body), "stored_size": len(body),
                 "headers_truncated": headers_truncated,
                 "inspection_complete": inspection_complete,
                 "content_encoding": clean_headers.get("content-encoding", "identity")}
        entry["raw_complete"] = not truncated
        try:
            from warcio.statusandheaders import StatusAndHeaders
            from warcio.warcwriter import WARCWriter

            block = io.BytesIO()
            writer = WARCWriter(block, gzip=False)
            target = urlsplit(safe)
            path_query = (target.path or "/") + ("?" + target.query if target.query else "")
            request = StatusAndHeaders(f"{method} {path_query} HTTP/1.1",
                                       list(safe_headers(request_headers or {}).items()),
                                       protocol="HTTP/1.1", is_http_request=True)
            writer.write_record(writer.create_warc_record(safe, "request", http_headers=request))
            clean_headers["content-length"] = str(len(body))
            if not body:
                clean_headers.pop("content-encoding", None)
            response = StatusAndHeaders(f"{status} Evidence Capture", list(clean_headers.items()),
                                        protocol="HTTP/1.1")
            writer.write_record(writer.create_warc_record(safe, "response", payload=io.BytesIO(body),
                                                          http_headers=response,
                                                          warc_headers_dict={"X-Evidence-Body-State": state,
                                                                             "X-Evidence-Raw-SHA256": _sha(raw_body)}))
            if self.used_bytes + self._warc_bytes + block.tell() > self.payload_limit:
                entry["body_state"] = "omitted-budget"
                entry["stored_sha256"] = None
                entry["stored_size"] = 0
                self.errors.append("WARC record omitted at byte budget")
            else:
                self._warc.write(block.getvalue())
                self._warc_bytes += block.tell()
        except ImportError:
            self.errors.append("warcio unavailable; WARC records omitted")
        if entry["body_state"].startswith("omitted"):
            self.omitted_count += 1
        self.responses.append(entry)

    def record_omission(self, url: str, method: str, status: int,
                        reason: str) -> None:
        """Disclose a fetched response deliberately excluded from the WARC."""
        if len(self.responses) >= min(1000, self.max_bytes // 10_000):
            self.unlisted_response_count += 1
        else:
            self.responses.append({"url": (safe_url(url) or "")[:2048],
                                   "method": method.upper(), "status": status,
                                   "body_state": reason, "stored_size": 0})
        self.omitted_count += 1

    def finalize(self) -> EvidenceInfo:
        if self._warc.tell():
            self.save_bytes("responses.warc", self._warc.getvalue(), sanitize=False,
                            safety_note="response bodies sanitized or omitted per response metadata")
        manifest_path = self.root / "manifest.json"
        bundle = self.root / "bundle.zip"
        while True:
            manifest = {"schema": 1, "captured_at": self.captured_at,
                        "files": self.files, "responses": self.responses,
                        "visual_captures": self.visual_captures,
                        "errors": sorted(set(self.errors)), "max_bytes": self.max_bytes,
                        "omitted_count": self.omitted_count,
                        "unlisted_response_count": self.unlisted_response_count}
            manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
            package = io.BytesIO()
            with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for item in self.files:
                    if item["state"] == "stored" and (self.root / item["path"]).exists():
                        archive.write(self.root / item["path"], item["path"])
                archive.writestr("manifest.json", manifest_bytes)
            if package.tell() <= self.max_bytes:
                break
            candidates = [item for item in self.files if item["state"] == "stored"
                          and item["path"] != "responses.warc"]
            if not candidates:
                candidates = [item for item in self.files if item["state"] == "stored"]
            if not candidates:
                raise ValueError("manifest alone exceeds evidence budget")
            item = candidates[-1]
            (self.root / item["path"]).unlink(missing_ok=True)
            self.used_bytes -= item.get("size", 0)
            item["state"] = "omitted-package-budget"
            item.pop("sha256", None)
            self.omitted_count += 1
            self.errors.append("file omitted to fit ZIP byte budget")
            if item["path"] == "responses.warc":
                for response in self.responses:
                    response["body_state"] = "omitted-package-budget"
                    response["stored_sha256"] = None
                    response["stored_size"] = 0
            elif Path(item["path"]).name in {"desktop.png", "mobile.png", "page.pdf"}:
                for host in self.visual_captures:
                    if item["path"].startswith(f"hosts/{host}/pages/"):
                        self.errors.append(f"Visual files removed to fit ZIP byte budget: {host}")
                        self.note_visual_capture(host, attempted=True, enabled=True)
        manifest_path.write_bytes(manifest_bytes)
        os.chmod(manifest_path, 0o600)
        bundle.write_bytes(package.getvalue())
        os.chmod(bundle, 0o600)
        return EvidenceInfo(bundle_path=str(bundle), manifest_path=str(manifest_path),
                            manifest_sha256=_sha(manifest_bytes), bundle_sha256=_sha(bundle.read_bytes()),
                            file_count=sum(item["state"] == "stored" for item in self.files),
                            response_count=len(self.responses), omitted_count=self.omitted_count,
                            errors=sorted(set(self.errors)),
                            visual_captures=dict(self.visual_captures))
