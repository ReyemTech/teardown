# Evidence Bundle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Save a bounded, privacy-safe and verifiable evidence bundle for every teardown scan, including Chromium captures by default.

**Architecture:** The existing HTTP client records scoped request hops into a per-run evidence store. A separate browser adapter captures rendered pages under the same scope and budget. The store writes sanitized WARC records, artifacts, identifiers, network snapshots, a hash manifest and a ZIP; the scan contract links to them.

**Tech Stack:** Python 3.10+, httpx, warcio, Playwright Chromium, dnspython, pytest.

**Spec:** Approved Axle task `axl-3167f914`, 2026-12-02.

## Global Constraints

- Passive, unauthenticated GET/HEAD only; same-host shallow crawl; bounded requests and bytes.
- Never persist raw credentials, cookies, tokens or unsafe query values.
- Keep machine JSON on stdout and reports under the configured data directory.
- Add optional evidence fields and bump schema from 1.6 to 1.7.
- Browser capture and evidence are on by default; `--no-evidence` disables them.

## Review Focus

- Cross-host redirects must be blocked in both HTTP and Chromium capture.
- Secret values in HTML, headers, URLs and browser artifacts must not be persisted.
- A missing Chromium runtime must yield an explicit partial bundle, not lose the scan.
- Budget exhaustion must yield a manifest entry showing omission or truncation.
- Old scan JSON must continue to load and compare without evidence fields.

---

### Task 1: HTTP capture and evidence store

**Files:** `teardown/http_client.py`, `teardown/evidence.py`, `tests/test_evidence.py`

**Interfaces:** `EvidenceStore(root: Path, max_bytes: int)` receives HTTP hops through `record_http(...)`; `finalize()` returns `EvidenceInfo`. `HttpClient` accepts an optional capture sink and bypasses cache while capturing.

- [ ] Write failing offline tests for redirect hops, response hashes, sanitized secret omission and byte caps.
- [ ] Run the focused tests and observe failures.
- [ ] Implement bounded raw transfer capture, WARC records, manifest files and deterministic ZIP.
- [ ] Run the focused tests and commit.

### Task 2: Browser, crawl and extraction

**Files:** `teardown/evidence_browser.py`, `teardown/evidence_extract.py`, `teardown/cli.py`, `tests/test_evidence_browser.py`

**Interfaces:** `capture_host(url, fetcher, store, depth=1)` saves same-host pages and public assets; the browser adapter saves DOM, MHTML, PNG and PDF with explicit partial errors.

- [ ] Write failing offline tests for link scope, crawl caps, identifier extraction and browser failure handling.
- [ ] Run focused tests and observe failures.
- [ ] Implement safe crawl and browser capture with request interception and budgets.
- [ ] Run focused tests and commit.

### Task 3: Network snapshot and contract integration

**Files:** `teardown/network.py`, `teardown/models.py`, `teardown/cli.py`, `teardown/mcp_server.py`, `tests/test_evidence_integration.py`

**Interfaces:** `EvidenceInfo` is optional on `ScanResult` and `HostTeardown`; scan orchestration finalizes one bundle per run.

- [ ] Write failing tests for schema 1.7, `--no-evidence`, and incomplete network sources.
- [ ] Run focused tests and observe failures.
- [ ] Add bounded network snapshot, orchestration and MCP settings.
- [ ] Run focused tests and commit.

### Task 4: Diff, rendering and documentation

**Files:** `teardown/diff.py`, `teardown/history.py`, `teardown/render.py`, `README.md`, `SECURITY.md`, `docs/**`, `pyproject.toml`, `tests/test_evidence_integration.py`

**Interfaces:** Report and diff expose content and network changes and the manifest hash without treating capture time or paths as changes.

- [ ] Write failing diff and markdown assertions.
- [ ] Run focused tests and observe failures.
- [ ] Implement comparison and report sections; document runtime, redactions and integrity limits.
- [ ] Run full offline suite, inspect artifacts, commit and report evidence.
