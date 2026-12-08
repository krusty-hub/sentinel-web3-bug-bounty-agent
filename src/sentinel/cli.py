"""SENTINEL command line interface.

Commands: init, scope-check, recon, map, hunt-web2, hunt-web3, validate,
report, run, dashboard, status, memory, tools, submit, export, review,
analyze (legacy combined local analysis), demo.

Safety defaults: passive recon only unless the operator passes explicit
flags; active Web2 testing requires --authorized-active plus in-scope base
URL and operator owned sessions; submission is dry-run unless
--human-approved is passed with platform credentials in the environment.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .agents import (EngagementContext, MapperAgent, MemoryAgent, ReconAgent,
                     ReporterAgent, ValidatorAgent, Web2HunterAgent,
                     Web3HunterAgent)
from .dashboard import render_dashboard, status_snapshot, watch
from .http_client import HttpClient
from .orchestrator import Orchestrator
from .ratelimit import RateLimiter
from .reporter import PLATFORMS, generate_report
from .scope import Scope, ScopeViolation, parse_scope_file, parse_scope_text
from .tig import TIG

_EXAMPLE_SCOPE = {
    "name": "example-protocol",
    "protocol_type": "lending",
    "platform": "immunefi",
    "domains": ["example.com", "*.example.com"],
    "excluded_domains": ["status.example.com"],
    "contracts": [
        {"address": "0x1111111111111111111111111111111111111111",
         "chain_id": 1, "label": "Vault"}
    ],
    "chain_ids": [1],
    "known_issues": [],
    "rewards": {"critical": 100000, "high": 25000, "medium": 5000, "low": 1000},
    "rules": {"rate_limit_rps": 1},
}


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=str))


def _load_scope(args: argparse.Namespace) -> Scope:
    if getattr(args, "scope", None):
        return parse_scope_file(args.scope)
    if getattr(args, "domain", None) or getattr(args, "contract", None):
        lines = [f"name: {getattr(args, 'name', None) or 'manual'}"]
        for domain in args.domain or []:
            lines.append(f"domain: {domain}")
        for contract in args.contract or []:
            lines.append(f"contract: {contract}")
        return parse_scope_text("\n".join(lines))
    raise ValueError("provide --scope FILE or manual --domain/--contract")


def _http(scope: Scope, rps: float = 1.0) -> HttpClient:
    interval = 1.0 / rps if rps > 0 else 0.0
    return HttpClient(rate_limiter=RateLimiter(interval, jitter=0.25),
                      scope=scope)


def _read_inputs(args: argparse.Namespace) -> dict[str, Any]:
    inputs: dict[str, Any] = {}
    solidity: dict[str, str] = {}
    for path in getattr(args, "contract_file", None) or []:
        solidity[Path(path).name] = Path(path).read_text(encoding="utf-8")
    if solidity:
        inputs["solidity"] = solidity
    source_files = []
    if getattr(args, "source_file", None) or getattr(args, "source_dir", None):
        from .source_analysis import collect_source_files
        for path in getattr(args, "source_file", None) or []:
            source_files.extend(collect_source_files(
                path, include_tests=bool(getattr(args, "include_tests", False))))
        for path in getattr(args, "source_dir", None) or []:
            source_files.extend(collect_source_files(
                path, include_tests=bool(getattr(args, "include_tests", False))))
    if source_files:
        inputs["source_files"] = source_files
    bundles = []
    for path in getattr(args, "bundle", None) or []:
        bundles.append({"name": Path(path).name,
                        "text": Path(path).read_text(encoding="utf-8")})
    if bundles:
        inputs["js_bundles"] = bundles
    if getattr(args, "abi", None):
        inputs["abi"] = json.loads(Path(args.abi).read_text(encoding="utf-8"))
    if getattr(args, "openapi", None):
        inputs["openapi"] = json.loads(
            Path(args.openapi).read_text(encoding="utf-8"))
    if getattr(args, "base_url", None):
        inputs["base_url"] = args.base_url
    if getattr(args, "web_url", None):
        inputs["web_urls"] = args.web_url
    inputs["xss_checks"] = bool(getattr(args, "xss_checks", False))
    inputs["sqli_checks"] = bool(getattr(args, "sqli_checks", False))
    inputs["exposed_checks"] = bool(getattr(args, "exposed_checks", False))
    inputs["admin_checks"] = bool(getattr(args, "admin_checks", False))
    inputs["authorized_active"] = bool(getattr(args, "authorized_active", False))
    if getattr(args, "sessions", None):
        inputs["sessions"] = json.loads(
            Path(args.sessions).read_text(encoding="utf-8"))
    if getattr(args, "endpoints", None):
        inputs["endpoint_specs"] = json.loads(
            Path(args.endpoints).read_text(encoding="utf-8"))
    if getattr(args, "resource_ids", None):
        inputs["resource_ids_a"] = [x.strip() for x in
                                    args.resource_ids.split(",") if x.strip()]
    if getattr(args, "tvl", None) is not None:
        inputs["tvl_usd"] = args.tvl
    if getattr(args, "bounty_cap", None) is not None:
        inputs["bounty_cap_usd"] = args.bounty_cap
    if getattr(args, "platform", None):
        inputs["platform"] = args.platform
    if getattr(args, "graphql_url", None):
        inputs["graphql_url"] = args.graphql_url
    local: dict[str, Any] = {}
    if getattr(args, "repo", None):
        local["repo_path"] = args.repo
    if getattr(args, "github_repo", None):
        local["github_repos"] = args.github_repo
    if getattr(args, "defillama_slug", None):
        local["defillama_slug"] = args.defillama_slug
    if local:
        inputs["local_inputs"] = local
    return inputs


def _context(args: argparse.Namespace, scope: Scope, tig: TIG) -> EngagementContext:
    return EngagementContext(
        scope=scope, tig=tig, inputs=_read_inputs(args),
        config={"llm_enabled": bool(getattr(args, "llm", False)),
                "memory_path": getattr(args, "memory_db", None) or ":memory:"},
        http=_http(scope, getattr(args, "rps", 1.0) or 1.0))


def _recon_clients(scope: Scope, http: HttpClient,
                   enabled: bool) -> dict[str, Any]:
    if not enabled:
        return {}
    from . import recon_clients as rc
    clients: dict[str, Any] = {
        "crtsh": rc.CrtShClient(http),
        "wayback": rc.WaybackClient(http),
        "github": rc.GitHubClient(http),
        "sourcify": rc.SourcifyClient(http),
        "defillama": rc.DefiLlamaClient(http),
        "shodan": rc.ShodanClient(http),
        "censys": rc.CensysClient(http),
        "securitytrails": rc.SecurityTrailsClient(http),
        "solodit": rc.SoloditClient(http),
    }
    chain_id = scope.chain_ids[0] if scope.chain_ids else 1
    clients["explorer"] = rc.ExplorerClient(http, chain_id=chain_id)
    rpc_url = os.environ.get("SENTINEL_RPC_URL")
    if rpc_url:
        clients["rpc"] = rc.JsonRpcClient(http, rpc_url)
    return clients


# -- commands --------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    root.mkdir(parents=True, exist_ok=True)
    scope_path = root / "scope.json"
    if args.scope:
        scope = parse_scope_file(args.scope)
        scope_path.write_text(json.dumps(scope.to_dict(), indent=2) + "\n")
    elif not scope_path.exists():
        scope_path.write_text(json.dumps(_EXAMPLE_SCOPE, indent=2) + "\n")
        scope = parse_scope_file(scope_path)
    else:
        scope = parse_scope_file(scope_path)
    with TIG(root / "sentinel.db") as tig:
        tig.audit("cli", "init", str(root))
        tig.kv_set("scope", scope.to_dict())
    _print_json({"initialized": str(root), "scope": str(scope_path),
                 "db": str(root / "sentinel.db"), "target": scope.name})
    return 0


def cmd_scope_check(args: argparse.Namespace) -> int:
    scope = _load_scope(args)
    result: dict[str, Any] = {"scope": scope.to_dict(), "checks": {}}
    for url in args.url or []:
        result["checks"][url] = scope.is_url_in_scope(url)
    if args.scope:
        for domain in args.domain or []:
            result["checks"][domain] = scope.is_domain_in_scope(domain)
    for address in args.address or []:
        result["checks"][address] = scope.is_contract_in_scope(
            address, args.chain)
    _print_json(result)
    return 0 if all(result["checks"].values()) else 2


def _single_agent(args: argparse.Namespace, agent: Any) -> int:
    scope = _load_scope(args)
    with TIG(args.db) as tig:
        tig.kv_set("scope", scope.to_dict())
        ctx = _context(args, scope, tig)
        if isinstance(agent, ReconAgent):
            ctx.inputs["recon_clients"] = _recon_clients(
                scope, ctx.http, bool(getattr(args, "online", False)))
        result = agent.run(ctx)
        if getattr(args, "out", None):
            Path(args.out).write_text(
                json.dumps(result, indent=2, default=str) + "\n")
        _print_json(result)
    return 0


def cmd_recon(args: argparse.Namespace) -> int:
    return _single_agent(args, ReconAgent())


def cmd_map(args: argparse.Namespace) -> int:
    return _single_agent(args, MapperAgent())


def cmd_hunt_web2(args: argparse.Namespace) -> int:
    return _single_agent(args, Web2HunterAgent())


def cmd_hunt_web3(args: argparse.Namespace) -> int:
    return _single_agent(args, Web3HunterAgent())


def cmd_validate(args: argparse.Namespace) -> int:
    scope = _load_scope(args) if (args.scope or args.domain) else Scope()
    with TIG(args.db) as tig:
        ctx = _context(args, scope, tig)
        if args.poc_results:
            ctx.inputs["poc_results"] = json.loads(
                Path(args.poc_results).read_text(encoding="utf-8"))
        _print_json(ValidatorAgent().run(ctx))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    with TIG(args.db) as tig:
        finding = tig.get_finding(args.finding_id)
        if finding is None:
            raise ValueError(f"finding {args.finding_id} not found")
        if args.poc_file:
            finding.poc_evidence = Path(args.poc_file).read_text(
                encoding="utf-8")
            if not finding.poc_steps:
                finding.poc_steps = ["Run the attached PoC artifact."]
            tig.update_finding(finding)
        report = generate_report(finding, platform=args.platform,
                                 allow_draft=args.draft)
        if args.poc_out:
            from .tool_adapters import generate_foundry_poc
            Path(args.poc_out).write_text(generate_foundry_poc(
                finding, args.contract_name or "Target",
                args.fork_block, "SENTINEL_RPC_URL"))
        if args.out:
            Path(args.out).write_text(report)
            _print_json({"report": args.out, "finding_id": finding.id,
                         "platform": args.platform})
        else:
            print(report)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    scope = _load_scope(args)
    with TIG(args.db) as tig:
        tig.kv_set("scope", scope.to_dict())
        ctx = _context(args, scope, tig)
        ctx.inputs["recon_clients"] = _recon_clients(
            scope, ctx.http, bool(args.online))
        orchestrator = Orchestrator(scope, tig,
                                    cost_budget_usd=args.budget)
        results = orchestrator.run_pipeline(ctx)
        summary = {
            "target": scope.name,
            "findings": [f.to_dict() for f in tig.list_findings()],
            "costs": results["costs"],
            "human_review": results["human_review"],
            "reports": list(results["reporter"]["reports"].keys()),
            "active_results": results["web2_hunter"].get(
                "active_results", []),
            "surface_summary": {
                "web_request_count": (tig.kv_get("surface_map", {}) or {}).get(
                    "web_request_count", 0),
                "routes": len((tig.kv_get("surface_map", {}) or {}).get(
                    "routes", [])),
                "params": (tig.kv_get("surface_map", {}) or {}).get(
                    "params", []),
                "env_vars": (tig.kv_get("surface_map", {}) or {}).get(
                    "env_vars", []),
                "secret_hits": (tig.kv_get("surface_map", {}) or {}).get(
                    "secret_hits", []),
                "source_maps": (tig.kv_get("surface_map", {}) or {}).get(
                    "source_maps", []),
                "excluded_web_urls": (tig.kv_get("surface_map", {}) or {}).get(
                    "excluded_web_urls", []),
            },
        }
        if args.out:
            Path(args.out).write_text(json.dumps(
                {**summary, "intelligence_sheet":
                 tig.kv_get("intelligence_sheet", {}),
                 "surface_map": tig.kv_get("surface_map", {})},
                indent=2, default=str) + "\n")
        _print_json(summary)
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    with TIG(args.db) as tig:
        if args.watch:
            watch(tig, interval=args.interval,
                  iterations=args.iterations)
        elif args.json:
            _print_json(status_snapshot(tig))
        else:
            print(render_dashboard(tig))
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    from .memory_store import MemoryStore
    store = MemoryStore(args.memory_db)
    if args.memory_command == "search":
        _print_json(store.search_similar(args.query, k=args.k))
    elif args.memory_command == "yield":
        _print_json(store.bounty_yield())
    elif args.memory_command == "export":
        print(store.export_json(args.out))
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    from .tool_adapters import doctor
    status = {k: v.to_dict() for k, v in doctor().items()}
    keys = ["ETHERSCAN_API_KEY", "GITHUB_TOKEN", "SHODAN_API_KEY",
            "CENSYS_API_ID", "SECURITYTRAILS_API_KEY", "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY", "DEDAUB_API_KEY"]
    _print_json({"tools": status,
                 "api_keys_configured": {k: bool(os.environ.get(k))
                                         for k in keys},
                 "llm_backend": os.environ.get("SENTINEL_LLM_BACKEND",
                                               "claude (default)")})
    return 0


def cmd_submit(args: argparse.Namespace) -> int:
    from .submission import get_adapter
    with TIG(args.db) as tig:
        finding = tig.get_finding(args.finding_id)
        if finding is None:
            raise ValueError(f"finding {args.finding_id} not found")
        report = generate_report(finding, platform=args.platform,
                                 allow_draft=True)
        adapter = get_adapter(args.platform,
                              dry_run=not args.human_approved)
        result = adapter.submit(report, finding.to_dict(),
                                human_approved=args.human_approved)
        tig.audit("reporter", "submission_attempt",
                  f"finding {finding.id} platform {args.platform} "
                  f"status {result.get('status')}")
        _print_json(result)
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    with TIG(args.db) as tig:
        if args.format == "graphml":
            text = tig.export_graphml()
        else:
            text = json.dumps(tig.export(), indent=2, default=str) + "\n"
    if args.out:
        Path(args.out).write_text(text)
        _print_json({"exported": args.out, "format": args.format})
    else:
        print(text)
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    with TIG(args.db) as tig:
        if args.resolve is not None:
            tig.resolve_review(args.resolve, args.decision)
        _print_json(tig.list_review())
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    """Legacy combined local analysis, kept for compatibility."""
    return cmd_run(args)


_DEMO_SOLIDITY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract DemoVault {
    address public owner;
    address public treasury;
    function initialize(address newOwner) public { owner = newOwner; }
    function setTreasury(address newTreasury) public { treasury = newTreasury; }
    function adminWithdraw(address to, uint256 amount) public {
        require(tx.origin == owner, "not owner");
        to.call{value: amount}("");
    }
    function execute(address target, bytes calldata data) public {
        target.delegatecall(data);
    }
}
"""

_DEMO_BUNDLE = """const config = {
  publishableKey: "pk_live_51H7qwertypublishablekey0000",
  stripeSecret: "sk_" + "live_" + "51H7qwertysecretkey00000000",
  apiUrl: "https://api.example.com/api/users",
  wsUrl: "wss://api.example.com/ws",
};
fetch("/api/users/1");
const role = "admin";
"""


def cmd_demo(args: argparse.Namespace) -> int:
    """Full offline pipeline against a local fixture target and samples."""
    from .demo_target import start_demo_target
    root = Path(args.directory)
    root.mkdir(parents=True, exist_ok=True)
    with start_demo_target() as base_url:
        scope = Scope(
            name="sentinel-demo", protocol_type="lending",
            platform="immunefi", domains=["127.0.0.1"],
            contracts=[], chain_ids=[1],
            rewards={"critical": 100000, "high": 25000, "medium": 5000})
        (root / "scope.json").write_text(
            json.dumps(scope.to_dict(), indent=2) + "\n")
        (root / "DemoVault.sol").write_text(_DEMO_SOLIDITY)
        (root / "bundle.js").write_text(_DEMO_BUNDLE)
        db_path = root / "sentinel.db"
        if db_path.exists():
            db_path.unlink()
        memory_path = root / "memory.db"
        if memory_path.exists():
            memory_path.unlink()
        with TIG(db_path) as tig:
            tig.kv_set("scope", scope.to_dict())
            ctx = EngagementContext(
                scope=scope, tig=tig,
                inputs={
                    "solidity": {"DemoVault.sol": _DEMO_SOLIDITY},
                    "js_bundles": [{"name": "bundle.js", "text": _DEMO_BUNDLE}],
                    "base_url": base_url,
                    "authorized_active": True,
                    "sessions": {
                        "a": {"name": "a", "headers":
                              {"Authorization": "Bearer demo-token-a"}},
                        "b": {"name": "b", "headers":
                              {"Authorization": "Bearer demo-token-b"}},
                    },
                    "endpoint_specs": [
                        {"method": "GET", "path_template": "/api/users/{id}",
                         "kind": "bola", "owner_marker": "alice"},
                        {"method": "GET", "path_template": "/api/admin",
                         "kind": "bfla"},
                    ],
                    "resource_ids_a": ["1"],
                    "graphql_url": f"{base_url}/graphql",
                    "tvl_usd": 10_000_000,
                    "bounty_cap_usd": 100_000,
                    "platform": "immunefi",
                    "local_inputs": {"economic_model": {"tvl_usd": 10_000_000}},
                },
                config={"memory_path": str(memory_path)},
                http=HttpClient(
                    rate_limiter=RateLimiter(0.05, jitter=0.01), scope=scope))
            results = Orchestrator(scope, tig).run_pipeline(ctx)
            findings = tig.list_findings()
            reports = results["reporter"]["reports"]
            for finding_id, report in reports.items():
                (root / f"report-{finding_id}.md").write_text(report)
            (root / "intelligence-sheet.json").write_text(json.dumps(
                tig.kv_get("intelligence_sheet", {}), indent=2,
                default=str) + "\n")
            (root / "surface-map.json").write_text(json.dumps(
                tig.kv_get("surface_map", {}), indent=2, default=str) + "\n")
            (root / "tig-export.json").write_text(json.dumps(
                tig.export(), indent=2, default=str) + "\n")
            summary = {
                "demo": str(root),
                "base_url": base_url,
                "findings_total": len(findings),
                "findings_by_status": {},
                "reports_written": sorted(reports.keys()),
                "human_review_pending": len(tig.list_review()),
                "costs": results["costs"],
                "memory_remembered": results["memory"].get("remembered", 0),
                "dashboard": status_snapshot(tig),
            }
            for finding in findings:
                summary["findings_by_status"][finding.status] = \
                    summary["findings_by_status"].get(finding.status, 0) + 1
            (root / "analysis.json").write_text(json.dumps(
                {"findings": [f.to_dict() for f in findings],
                 "recon": tig.kv_get("intelligence_sheet", {}),
                 "surface_map": tig.kv_get("surface_map", {})},
                indent=2, default=str) + "\n")
            if reports:
                (root / "report.md").write_text(
                    reports[sorted(reports, key=int)[0]])
            (root / "summary.json").write_text(
                json.dumps(summary, indent=2, default=str) + "\n")
            _print_json(summary)
    return 0


def _add_scope_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--scope", help="scope file: Immunefi JSON, HackenProof "
                                   "YAML, or plain text")
    p.add_argument("--name", help="manual scope name")
    p.add_argument("--domain", action="append",
                   help="manual in-scope domain (repeatable)")
    p.add_argument("--contract", action="append",
                   help="manual in-scope contract address (repeatable)")


def _add_input_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--contract-file", "--solidity", action="append", default=[],
                   help="Solidity source file (repeatable)")
    p.add_argument("--bundle", action="append", default=[],
                   help="JS bundle file (repeatable)")
    p.add_argument("--source-file", action="append", default=[],
                   help="non-Solidity source file: C, C++, Go, Rust, "
                        "Python, JS, TS (repeatable)")
    p.add_argument("--source-dir", action="append", default=[],
                   help="source tree to analyze as text only, never "
                        "built or executed (repeatable)")
    p.add_argument("--include-tests", action="store_true",
                   help="include test directories in source analysis")
    p.add_argument("--abi", help="ABI JSON file")
    p.add_argument("--openapi", help="OpenAPI/Swagger JSON file")
    p.add_argument("--base-url", help="in-scope target base URL")
    p.add_argument("--web-url", action="append", default=[],
                   help="in-scope web page to map (repeatable)")
    p.add_argument("--xss-checks", action="store_true",
                   help="run benign reflected XSS marker checks; requires "
                        "--authorized-active")
    p.add_argument("--sqli-checks", action="store_true",
                   help="run benign SQLi quote/true/false differentials "
                        "on discovered params; requires --authorized-active")
    p.add_argument("--exposed-checks", action="store_true",
                   help="inventory fetched routes, bundles, source maps, "
                        "env vars and keys; check sensitive routes; "
                        "requires --authorized-active")
    p.add_argument("--admin-checks", action="store_true",
                   help="unauthenticated status check for discovered "
                        "admin/debug/internal routes; requires "
                        "--authorized-active")
    p.add_argument("--authorized-active", action="store_true",
                   help="operator confirms active testing is authorized")
    p.add_argument("--sessions", help="JSON file with operator sessions a/b")
    p.add_argument("--endpoints", help="JSON file with endpoint specs")
    p.add_argument("--resource-ids", help="comma separated ids owned by A")
    p.add_argument("--graphql-url", help="in-scope GraphQL endpoint")
    p.add_argument("--tvl", type=float, help="protocol TVL in USD")
    p.add_argument("--bounty-cap", type=float, help="bounty ceiling in USD")
    p.add_argument("--platform", choices=PLATFORMS)
    p.add_argument("--rps", type=float, default=1.0,
                   help="max requests per second per domain (default 1)")
    p.add_argument("--llm", action="store_true",
                   help="enable LLM business-logic layer")
    p.add_argument("--memory-db", help="long-term memory SQLite path")
    p.add_argument("--repo", help="local repository path for recon")
    p.add_argument("--github-repo", action="append",
                   help="owner/name GitHub repo for recon (repeatable)")
    p.add_argument("--defillama-slug", help="DefiLlama protocol slug")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="SENTINEL multi-agent Web3 bug bounty researcher")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create an engagement directory")
    p.add_argument("directory", nargs="?", default="sentinel-engagement")
    p.add_argument("--scope")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scope-check", help="parse scope and test targets")
    _add_scope_args(p)
    p.add_argument("--url", action="append", default=[])
    p.add_argument("--address", action="append", default=[])
    p.add_argument("--chain", type=int)
    p.set_defaults(func=cmd_scope_check)

    for name, func, help_text in (
            ("recon", cmd_recon, "Phase 0 passive intelligence"),
            ("map", cmd_map, "Phase 1 attack surface mapping"),
            ("hunt-web2", cmd_hunt_web2, "Phase 2 Web2 hunting"),
            ("hunt-web3", cmd_hunt_web3, "Phase 3 contract hunting")):
        p = sub.add_parser(name, help=help_text)
        _add_scope_args(p)
        _add_input_args(p)
        p.add_argument("--db", default="sentinel.db")
        p.add_argument("--online", action="store_true",
                       help="enable passive third-party recon APIs")
        p.add_argument("--out")
        p.set_defaults(func=func)

    p = sub.add_parser("validate", help="Phase 4 validation gate")
    _add_scope_args(p)
    _add_input_args(p)
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--poc-results", help="JSON map of PoC results")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("report", help="Phase 5 platform report")
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--finding-id", type=int, required=True)
    p.add_argument("--platform", choices=PLATFORMS, default="generic")
    p.add_argument("--poc-file")
    p.add_argument("--poc-out", help="write generated Foundry PoC here")
    p.add_argument("--contract-name")
    p.add_argument("--fork-block", type=int)
    p.add_argument("--draft", action="store_true")
    p.add_argument("--out")
    p.set_defaults(func=cmd_report)

    for name in ("run", "analyze"):
        p = sub.add_parser(name, help="full pipeline recon to report")
        _add_scope_args(p)
        _add_input_args(p)
        p.add_argument("--db", default="sentinel.db")
        p.add_argument("--online", action="store_true")
        p.add_argument("--budget", type=float, default=5.0)
        p.add_argument("--out")
        p.set_defaults(func=cmd_run if name == "run" else cmd_analyze)

    for name in ("dashboard", "status"):
        p = sub.add_parser(name, help="terminal dashboard")
        p.add_argument("--db", default="sentinel.db")
        p.add_argument("--json", action="store_true")
        p.add_argument("--watch", action="store_true")
        p.add_argument("--interval", type=float, default=2.0)
        p.add_argument("--iterations", type=int)
        p.set_defaults(func=cmd_dashboard)

    p = sub.add_parser("memory", help="long-term memory")
    p.add_argument("--memory-db", default="sentinel-memory.db")
    mem = p.add_subparsers(dest="memory_command", required=True)
    q = mem.add_parser("search")
    q.add_argument("query")
    q.add_argument("--k", type=int, default=5)
    mem.add_parser("yield")
    q = mem.add_parser("export")
    q.add_argument("--out")
    p.set_defaults(func=cmd_memory)

    p = sub.add_parser("tools", help="external tool and key status")
    tools_sub = p.add_subparsers(dest="tools_command", required=True)
    tools_sub.add_parser("doctor")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("submit", help="platform submission (dry-run default)")
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--finding-id", type=int, required=True)
    p.add_argument("--platform", choices=("immunefi", "hackenproof",
                                          "hackerone"), required=True)
    p.add_argument("--human-approved", action="store_true",
                   help="human approved real submission")
    p.set_defaults(func=cmd_submit)

    p = sub.add_parser("export", help="export TIG")
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--format", choices=("json", "graphml"), default="json")
    p.add_argument("--out")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("review", help="human review queue")
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--resolve", type=int)
    p.add_argument("--decision", default="approved")
    p.set_defaults(func=cmd_review)

    p = sub.add_parser("demo", help="offline end-to-end demo")
    p.add_argument("directory", nargs="?", default="sentinel-demo")
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ScopeViolation as exc:
        print(f"scope violation: {exc}", file=sys.stderr)
        return 2
    except PermissionError as exc:
        print(f"permission refused: {exc}", file=sys.stderr)
        return 2
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
