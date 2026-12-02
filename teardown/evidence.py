"""Private, bounded and explicitly sanitized evidence bundles."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .models import EvidenceInfo
from .safety import safe_headers, safe_url

_SENSITIVE_BODY = re.compile(rb"(?i)(?:api[_-]?key|secret|token|password|authorization|bearer|private[_-]?key|session[_-]?id)\s*[=:]\s*[^\s,;<>]{4,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")
_KNOWN_TOKENS = re.compile(rb"\b(?:sk_(?:live|test)_[A-Za-z0-9]{8,}|rk_(?:live|test)_[A-Za-z0-9]{8,}|phc_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def contains_secret(data: bytes) -> bool:
    if _SENSITIVE_BODY.search(data) or _KNOWN_TOKENS.search(data):
        return True
    if len(data) > 8_000_000 or b"\x00" in data[:4096]:
        return False
    from .collectors.html_js import detect_secret_leaks
    return any(leak.type not in {"ga_measurement_id", "stripe_pk"}
               for leak in detect_secret_leaks(data.decode("utf-8", errors="ignore"), ""))


class EvidenceStore:
    """One scan's evidence. Every saved byte participates in the budget."""

    def __init__(self, root: Path, max_bytes: int = 100_000_000,
                 include_source_maps: bool = True) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        self.max_bytes = max_bytes
        self.include_source_maps = include_source_maps
        self.used_bytes = 0
        self.files: list[dict[str, Any]] = []
        self.responses: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.omitted_count = 0
        self._warc = io.BytesIO()
        self._warc_bytes = 0
        self.captured_at = datetime.now(timezone.utc).isoformat()

    def save_bytes(self, name: str, data: bytes, *, source_url: str | None = None,
                   sanitize: bool = True, safety_note: str | None = None) -> str | None:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError("unsafe evidence filename")
        original_hash = _sha(data)
        if sanitize and contains_secret(data):
            self.omitted_count += 1
            self.files.append({"path": name, "source_url": safe_url(source_url),
                               "raw_sha256": original_hash, "state": "omitted-sensitive"})
            return None
        reserved = 0 if name == "responses.warc" else self._warc_bytes
        if len(data) + self.used_bytes + reserved > self.max_bytes:
            self.omitted_count += 1
            self.files.append({"path": name, "source_url": safe_url(source_url),
                               "raw_sha256": original_hash, "state": "omitted-budget"})
            return None
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(data)
        os.chmod(target, 0o600)
        self.used_bytes += len(data)
        self.files.append({"path": name, "source_url": safe_url(source_url),
                           "sha256": _sha(data), "raw_sha256": original_hash,
                           "size": len(data), "state": "stored",
                           "safety_note": safety_note or "pattern-screened"})
        return name

    def record_http(self, url: str, method: str, status: int, headers: dict[str, str],
                    raw_body: bytes, *, truncated: bool = False,
                    request_headers: dict[str, str] | None = None) -> None:
        """Record one fetched redirect or terminal response, without secrets."""
        safe = safe_url(url) or ""
        if not self.include_source_maps and urlsplit(safe).path.endswith(".map"):
            self.omitted_count += 1
            self.responses.append({"url": safe, "method": method, "status": status,
                                   "raw_sha256": _sha(raw_body),
                                   "body_state": "omitted-no-artifacts"})
            return
        clean_headers = safe_headers({str(k).lower(): str(v) for k, v in headers.items()})
        sensitive = contains_secret(raw_body)
        encoded = bool(clean_headers.get("content-encoding"))
        state = ("omitted-sensitive" if sensitive else "omitted-encoded" if encoded else
                 "truncated" if truncated else "stored")
        body = b"" if sensitive or encoded else raw_body
        if len(body) + self.used_bytes + self._warc_bytes + 1024 > self.max_bytes:
            body = b""
            state = "omitted-budget"
        entry = {"url": safe, "method": method, "status": status,
                 "headers": clean_headers, "raw_sha256": _sha(raw_body),
                 "stored_sha256": _sha(body) if body else None,
                 "body_state": state, "raw_size": len(raw_body), "stored_size": len(body)}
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
            if self.used_bytes + self._warc_bytes + block.tell() > self.max_bytes:
                entry["body_state"] = "omitted-budget"
                self.omitted_count += 1
                self.errors.append("WARC record omitted at byte budget")
            else:
                self._warc.write(block.getvalue())
                self._warc_bytes += block.tell()
        except ImportError:
            self.errors.append("warcio unavailable; WARC records omitted")
        if entry["body_state"].startswith("omitted"):
            self.omitted_count += 1
        self.responses.append(entry)

    def finalize(self) -> EvidenceInfo:
        if self._warc.tell():
            self.save_bytes("responses.warc", self._warc.getvalue(), sanitize=False,
                            safety_note="response bodies sanitized or omitted per response metadata")
        manifest = {"schema": 1, "captured_at": self.captured_at,
                    "files": self.files, "responses": self.responses,
                    "errors": sorted(set(self.errors)), "max_bytes": self.max_bytes}
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
        manifest_path = self.root / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        os.chmod(manifest_path, 0o600)
        bundle = self.root / "bundle.zip"
        with zipfile.ZipFile(bundle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for item in self.files:
                if item["state"] == "stored" and (self.root / item["path"]).exists():
                    archive.write(self.root / item["path"], item["path"])
            archive.write(manifest_path, "manifest.json")
        os.chmod(bundle, 0o600)
        return EvidenceInfo(bundle_path=str(bundle), manifest_path=str(manifest_path),
                            manifest_sha256=_sha(manifest_bytes), bundle_sha256=_sha(bundle.read_bytes()),
                            file_count=sum(item["state"] == "stored" for item in self.files),
                            response_count=len(self.responses), omitted_count=self.omitted_count,
                            errors=sorted(set(self.errors)))
