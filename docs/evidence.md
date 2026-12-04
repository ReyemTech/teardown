# Evidence bundles

Every scan writes a private `<data-dir>/reports/<domain>/<run-id>/evidence/`
directory and `bundle.zip`. The bundle includes `manifest.json`, a WARC of
scanner HTTP request/response hops (including redirects), captured public HTML,
visible text and bounded identifiers, network observations and Chromium captures.
The report prints the manifest SHA-256. `--json-only` still saves evidence.
JSON paths to the ZIP and manifest are relative to `evidence.report_dir`.
`--out-dir` selects that report directory directly; `--name` names only the
JSON/Markdown files inside it.

Install the required Chromium binary with `python -m playwright install chromium`.
Browser capture uses one same-host context per page, GET/HEAD only, blocks
service workers, and caps requests. It records rendered HTML, MHTML, 1440-pixel
and 390-pixel full-page PNGs and PDF. It records explicit errors if Chromium or
a page capture fails. Browser fetches are distinct from the scanner WARC and
are not guaranteed to be replayable from it alone. Browser requests share the
scanner's token-bucket pace; the browser enforces its own 60-request cap and
same-host route guard. Redirects are fetched one hop at a time with a 10-hop
cap, and every hop is checked and paced. A redirect that sets a cookie or
changes hosts is blocked. Browser resources are streamed through the shared
HTTP client's rate and concurrency limits; bodies over 4 MB are cut off and
not fulfilled. Each hop uses a fresh cookie-free transport.
The route aborts requests carrying Cookie or Authorization headers and requests
whose URL matches cookies set during navigation. Navigation also rejects
credential-bearing query or fragment parameters.

The scanner crawls at most five same-host HTML pages per host, at depth 1 by
default, and fetches at most 30 discovered or standard assets per host. It
never follows discovered links containing credential query keys, submits
forms, logs in, or probes API paths inferred from source maps. It fetches
`robots.txt` before expanding linked pages, honors available disallow rules,
and records an unavailable state before failing open when the file cannot be
read. OAuth code, state, ticket and assertion links are excluded from the
saved link inventory and from crawling. The linked-page crawler blocks
cross-host redirects. An initial scan redirect to another in-scope host can
still establish liveness, but its destination response is marked
`omitted-cross-host` and excluded from that host's WARC. GraphQL POST probes
may still run for the existing scan contract,
but their request and response are omitted from the evidence WARC and recorded
as such in the manifest. Network snapshots
include observed DNS/routing data and bounded DNS record queries. TLS stores
the verified chain when exposed by the HTTP transport, or the leaf certificate
with a clear fallback state. The external egress-IP lookup is opt-in.
Attribution is to observed infrastructure, not a claim about the operator or
physical server.

Set `--evidence-max-mb` (default 100, minimum 1) or `--evidence-depth` (0–2) to change
bounds; `--no-evidence` disables the bundle. `--no-artifacts` also omits source
map responses from the WARC. The manifest lists each file's SHA-256 and each
response's raw transfer SHA-256 separately from the stored hash. The scanner
requests gzip or deflate and decodes either within the response cap for secret
inspection. An unexpected Brotli or other unsupported encoding is omitted.
Original encoded transfer bytes are retained only when decoding completes and
the inspected content is safe. Unrecognized, incomplete, or unsafe encoded
bodies are omitted; budget omissions and truncations are
labeled. If necessary, files are dropped from the package and marked omitted
to keep `bundle.zip` within the configured byte cap. The unpacked report
directory and optional timestamp sidecar can use additional space. The archive
is therefore not always a byte-exact copy of the server
response. A manifest hash checks consistency, while its local timestamp is
not independent proof of capture time. `--evidence-tsa-request` writes
`timestamp.tsq` beside the ZIP. Submit that request to a trusted TSA manually,
save its response, and verify it with the TSA's certificate and the manifest.
Teardown does not automatically submit a digest to a third party or claim an
unverified TSA token as proof. The request file is not inside the ZIP because
it is derived from the finalized manifest hash.

For manual attestation, submit `timestamp.tsq` to a TSA you trust with
`Content-Type: application/timestamp-query`, save its DER response as
`timestamp.tsr`, then verify with `openssl ts -verify -in timestamp.tsr
-queryfile timestamp.tsq -CAfile tsa-ca.pem` using the TSA's trusted CA file.
The tool never performs this submission or verification itself.

`--evidence-egress-ip` opts in to a single public-IP lookup at api.ipify.org.
The network snapshot includes bounded DNS records, a TLS leaf certificate or
verified chain when the transport exposes one, CT responses from crt.sh and
CertSpotter, and RDAP for `.com`/`.net` domains via Verisign. Other TLDs and
unavailable sources are marked explicitly; RIPEstat route/registration data
remains in the observed network block. The IP lookup only reports the capturing
machine's observed egress address, not any target origin.

Visual files are binary and cannot be reliably redacted. Capture omits them
when the rendered DOM matches known secret patterns, and their manifest entries
say they received a DOM screen only. Review screenshots and PDFs before sharing.
The manifest and scan JSON also record `visual_captures` by host, including
whether desktop/mobile screenshots and PDF were saved, withheld for sensitive
content, or unavailable. A public CSP nonce or CSRF attribute can be ignored
for the in-memory visual screen, but the original HTML response remains omitted
by the archive screen. Those allowlisted attribute values are replaced in the
HTML sent to Chromium, so CSS using `attr(nonce)`, `attr(data-csrf)`, or a CSRF
meta tag's `attr(content)` cannot paint the original values. This can change
styles guarded by a CSP nonce. In this visual-only mode, rendered HTML and MHTML
are always omitted, including MIME-encoded copies; only screened screenshots
and PDF can be retained. The CLI summary and Markdown report show the visual
status and reason.
During visual-only capture, Chromium disables page JavaScript before navigation.
Static HTML and CSS can still produce screenshots and PDFs, but content drawn or
loaded by scripts may be missing. Any JavaScript response the browser requests
still receives a separate in-memory secret screen as a further safeguard. The
archive screen remains strict, so a bundle omitted from the WARC is not saved
through the visual path. Browser response cookies are stripped before
fulfillment, and a blocked same-host resource marks the visual capture
incomplete.

To verify a bundle, compare the report's manifest hash with
`shasum -a 256 manifest.json`, then compare each stored file with its manifest
entry. Keep the report directory private and review it before disclosure.
