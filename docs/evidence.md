# Evidence bundles

Every scan writes a private `<data-dir>/reports/<domain>/<run-id>/evidence/`
directory and `bundle.zip`. The bundle includes `manifest.json`, a WARC of
scanner HTTP request/response hops (including redirects), captured public HTML,
visible text and bounded identifiers, network observations and Chromium captures.
The report prints the manifest SHA-256. `--json-only` still saves evidence.

Install the required Chromium binary with `python -m playwright install chromium`.
Browser capture uses one same-host context per page, GET/HEAD only, blocks
service workers, and caps requests. It records rendered HTML, MHTML, 1440-pixel
and 390-pixel full-page PNGs and PDF. It records explicit errors if Chromium or
a page capture fails. Browser fetches are distinct from the scanner WARC and
are not guaranteed to be replayable from it alone. Browser requests share the
scanner's token-bucket pace; the browser enforces its own 60-request cap and
same-host route guard. Browser transport concurrency remains Chromium-managed.

The scanner crawls at most five same-host HTML pages per host, at depth 1 by
default, and fetches at most 30 discovered or standard assets per host. It
never follows discovered links containing credential query keys, submits
forms, logs in, or probes API paths inferred from source maps. Network snapshots
include the observed DNS/routing data and a bounded DNS record query. TLS
stores the leaf certificate when the HTTP transport exposes it; chain and
external egress-IP lookup are explicitly marked unavailable. Attribution is
to observed infrastructure, not a claim about the operator or physical server.

Set `--evidence-max-mb` (default 100) or `--evidence-depth` (0–2) to change
bounds; `--no-evidence` disables the bundle. `--no-artifacts` also omits source
map responses from the WARC. The manifest lists each file's SHA-256 and each
response's raw transfer SHA-256 separately from the stored hash. Bodies that
match secret patterns or use content encoding are omitted, and budget omissions or truncations are
labeled. The archive is therefore not always a byte-exact copy of the server
response. A manifest hash checks consistency, while its local timestamp is
not independent proof of capture time. RFC 3161 attestation is not currently
implemented.

Visual files are binary and cannot be reliably redacted. Capture omits them
when the rendered DOM matches known secret patterns, and their manifest entries
say they received a DOM screen only. Review screenshots and PDFs before sharing.

To verify a bundle, compare the report's manifest hash with
`shasum -a 256 manifest.json`, then compare each stored file with its manifest
entry. Keep the report directory private and review it before disclosure.
