# Visual Evidence Screening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Capture safe screenshots and PDFs when anonymous page HTML contains public CSP nonce or CSRF metadata, while continuing to omit raw token-bearing HTML from the archive.

**Architecture:** Archive screening remains strict. A separate visual screen permits only narrowly recognized nonce/CSRF markup through the in-memory browser route, then checks every frame, shadow root and populated credential input before saving visual files. In visual-only mode, rendered HTML and MHTML are always omitted. An explicit status records whether visuals were saved or why they were withheld.

**Tech Stack:** Python 3.10+, httpx, Playwright Chromium, pytest.

**Spec:** Human-approved Axle task `axl-6abe49d2`, 2026-12-03.

## Global Constraints

- Keep raw token-bearing HTML and MHTML omitted from files, WARC and ZIP.
- Preserve same-host, GET/HEAD, cookie, redirect, rate and byte-budget guards.
- Fail closed if rendered content or a frame cannot be inspected. Never save a detected password or other credential.
- Use synthetic offline fixtures and a loopback Chromium smoke; do not scan the external target again.

## Review Focus

- Public nonce and CSRF metadata mixed with a real password: the password still blocks all visual files.
- A nonce-like string in ordinary text or a non-HTML response: it remains screened strictly.
- Sensitive iframe or shadow-root content: no screenshot or PDF is retained.
- Oversized or unavailable rendered DOM: visual capture is withheld with a reason.
- Browser request with cookies, off-host redirect or unsupported method: existing guard still rejects it.

---

### Task 1: Separate visual and archive screening

**Files:** `teardown/evidence.py`, `teardown/evidence_capture.py`, `teardown/evidence_browser.py`, `tests/test_evidence.py`

**Interface:** Add a visual-only screening function for HTML that masks only public nonce and CSRF metadata in a temporary copy, then applies the existing secret detector. Keep `contains_secret()` unchanged for persisted bytes.

- [ ] Add tests showing token-bearing server HTML is omitted while browser capture is attempted, and public metadata can pass browser guards.
- [ ] Run those tests and confirm the expected failures.
- [ ] Implement visual-only browser routing and final rendered-frame screening. Save screenshot/PDF only after all checks pass; always withhold rendered HTML and MHTML in visual-only mode.
- [ ] Add tests proving a real password, iframe secret and non-HTML secret still block visual retention.
- [ ] Run focused tests, then the complete offline suite.

### Task 2: Explain visual capture outcomes

**Files:** `teardown/evidence.py`, `teardown/models.py`, `teardown/render.py`, `teardown/terminal.py`, `teardown/cli.py`, `tests/test_evidence.py`

**Interface:** Record per-host visual status (`saved` or `omitted`, with a bounded reason) in the manifest and versioned scan result. Show it in Markdown and the CLI summary without printing token values.

- [ ] Add a test for saved/omitted manifest, JSON, Markdown and CLI status.
- [ ] Run the test and confirm it fails for missing status.
- [ ] Implement the minimal status propagation and bump the scan schema if the JSON contract changes.
- [ ] Run focused tests and the full suite; execute a loopback Chromium smoke if the browser is installed.
- [ ] Check the diff for credentials and formatting, then commit.
