"""Optional FastMCP stdio interface around the existing scan contract."""

from __future__ import annotations

import argparse
from contextlib import nullcontext

from .cli import run_scan
from .history import HistoryStore
from .models import to_dict


def create_server(*, history_enabled: bool = True, artifacts_enabled: bool = True,
                  evidence_enabled: bool = True, evidence_max_mb: int = 100,
                  evidence_depth: int = 1, evidence_tsa_request: bool = False,
                  evidence_egress_ip: bool = False,
                  data_dir: str | None = None):
    try:
        from fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("Install teardown[mcp] to run the MCP server") from exc

    server = FastMCP("teardown")

    async def stored_scan(target: str, **kwargs):
        context = HistoryStore(data_dir) if history_enabled else nullcontext(None)
        with context as history:
            return await run_scan(target, data_dir=data_dir, history=history,
                                  save_artifacts=artifacts_enabled,
                                  save_evidence=evidence_enabled,
                                  evidence_max_mb=evidence_max_mb,
                                  evidence_depth=evidence_depth,
                                  evidence_tsa_request=evidence_tsa_request,
                                  evidence_egress_ip=evidence_egress_ip, **kwargs)

    @server.tool(annotations={"readOnlyHint": False, "destructiveHint": False,
                              "idempotentHint": False, "openWorldHint": True})
    async def teardown_host(url: str) -> dict:
        """Collect public frontend signals for one host."""
        result = await stored_scan(url, single=True, active_dns=False, wordlist=None,
                                max_hosts=1, max_probes=1, concurrency=10,
                                rate_per_sec=8.0)
        return to_dict(result.hosts[0])

    @server.tool(annotations={"readOnlyHint": False, "destructiveHint": False,
                              "idempotentHint": False, "openWorldHint": True})
    async def teardown_domain(domain: str, max_hosts: int = 25, max_probes: int = 100,
                              active_dns: bool = False, use_subfinder: bool = False) -> dict:
        """Collect a full domain ScanResult; active DNS is opt-in."""
        result = await stored_scan(domain, single=False, active_dns=active_dns, wordlist=None,
                                max_hosts=max_hosts, max_probes=max_probes,
                                concurrency=10, rate_per_sec=8.0,
                                use_subfinder=use_subfinder)
        return to_dict(result)

    @server.tool(annotations={"readOnlyHint": True, "destructiveHint": False,
                              "idempotentHint": True, "openWorldHint": True})
    async def enumerate_subdomains(domain: str, use_subfinder: bool = False) -> dict:
        """List in-scope hosts from passive sources without liveness probes."""
        from .cli import _normalize
        from .enumerate import enumerate_subdomains as collect_subdomains
        from .http_client import HttpClient
        _url, _host, root = _normalize(domain)
        async with HttpClient(root_domain=root) as client:
            hosts, info = await collect_subdomains(root, client,
                                                  use_subfinder=use_subfinder)
        return {"hosts": hosts, "enumeration": to_dict(info)}

    @server.tool(annotations={"readOnlyHint": False, "destructiveHint": False,
                              "idempotentHint": False, "openWorldHint": True})
    async def scan_domain(domain: str, single: bool = False, max_hosts: int = 25,
                          max_probes: int = 100) -> dict:
        """Collect public frontend signals for a domain with bounded passive scanning."""
        result = await stored_scan(domain, single=single, active_dns=False, wordlist=None,
                                max_hosts=max_hosts, max_probes=max_probes,
                                concurrency=10, rate_per_sec=8.0)
        return to_dict(result)

    @server.tool(annotations={"readOnlyHint": True, "destructiveHint": False,
                              "idempotentHint": True, "openWorldHint": False})
    def diff_scans(old: dict, new: dict) -> dict:
        """Compare two ScanResult JSON objects by normalized host signals."""
        from .diff import diff_results
        return diff_results(old, new)

    return server


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="teardown-mcp")
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--data-dir", default=None,
                        help="Data home for cache and SQLite history (default: ~/.teardown).")
    parser.add_argument("--no-history", action="store_true",
                        help="Do not save MCP scan results to SQLite history.")
    parser.add_argument("--no-artifacts", action="store_true",
                        help="Do not retain first-party bundles with exposed source maps.")
    parser.add_argument("--no-evidence", action="store_true",
                        help="Disable evidence bundle and Chromium capture.")
    parser.add_argument("--evidence-max-mb", type=int, default=100)
    parser.add_argument("--evidence-depth", type=int, default=1)
    parser.add_argument("--evidence-tsa-request", action="store_true")
    parser.add_argument("--evidence-egress-ip", action="store_true")
    args = parser.parse_args(argv)
    if args.evidence_max_mb < 1 or not 0 <= args.evidence_depth <= 2:
        parser.error("evidence max MB must be positive and depth must be 0–2")
    server = create_server(history_enabled=not args.no_history,
                           artifacts_enabled=not args.no_artifacts,
                           evidence_enabled=not args.no_evidence,
                           evidence_max_mb=args.evidence_max_mb,
                           evidence_depth=args.evidence_depth,
                           evidence_tsa_request=args.evidence_tsa_request,
                           evidence_egress_ip=args.evidence_egress_ip,
                           data_dir=args.data_dir)
    if args.transport == "http":
        server.run(transport="http", host=args.host, port=args.port)
    else:
        server.run(transport="stdio")


if __name__ == "__main__":
    main()
