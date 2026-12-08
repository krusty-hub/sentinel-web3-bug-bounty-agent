"""SENTINEL command line interface.

Commands: init, scope-check, analyze, report, demo.
No command performs network access except ``analyze --crtsh``, which the
operator must pass explicitly.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .abi import parse_abi
from .dedupe import find_duplicates
from .hypotheses import seed_hypotheses
from .models import Finding
from .orchestrator import Orchestrator, Phase
from .recon import passive_recon
from .reporter import PLATFORMS, generate_report
from .scope import Scope, ScopeViolation, parse_scope_file
from .secrets import classify_bundle
from .solidity import analyze_solidity
from .tig import TIG
from .validator import validate

_EXAMPLE_SCOPE = {
    "name": "example-protocol",
    "protocol_type": "lending",
    "domains": ["example.com", "*.example.com"],
    "excluded_domains": ["status.example.com"],
    "contracts": [
        {"address": "0x1111111111111111111111111111111111111111",
         "chain_id": 1, "label": "Vault"}
    ],
    "chain_ids": [1],
    "known_issues": [],
}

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
}
"""

_DEMO_BUNDLE = """const config = {
  publishableKey: "pk_live_51H7qwertypublishablekey0000",
  stripeSecret: "sk_" + "live_" + "51H7qwertysecretkey00000000",
};
"""


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, sort_keys=True))


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    root.mkdir(parents=True, exist_ok=True)
    scope_path = root / "scope.json"
    if not scope_path.exists():
        scope_path.write_text(json.dumps(_EXAMPLE_SCOPE, indent=2) + "\n")
    with TIG(root / "sentinel.db") as tig:
        tig.audit("cli", "init", str(root))
    _print_json({"initialized": str(root), "scope": str(scope_path),
                 "db": str(root / "sentinel.db")})
    return 0


def cmd_scope_check(args: argparse.Namespace) -> int:
    scope = parse_scope_file(args.scope)
    checks: dict[str, bool] = {}
    if args.domain:
        checks[f"domain:{args.domain}"] = scope.is_domain_in_scope(args.domain)
    if args.contract:
        checks[f"contract:{args.contract}"] = scope.is_contract_in_scope(
            args.contract, args.chain)
    if args.chain is not None and not args.contract:
        checks[f"chain:{args.chain}"] = scope.is_chain_in_scope(args.chain)
    if not checks:
        print("nothing to check: pass --domain, --contract, or --chain",
              file=sys.stderr)
        return 2
    _print_json({"scope": scope.name, "checks": checks})
    return 0 if all(checks.values()) else 2


def _analyze(scope: Scope, tig: TIG, solidity_files: list[Path],
             bundle_files: list[Path], abi_files: list[Path],
             subdomains: list[str], enable_crtsh: bool) -> dict:
    orch = Orchestrator(scope, tig)
    recon = passive_recon(scope, tig, local_subdomains=subdomains,
                          enable_crtsh=enable_crtsh)
    orch.advance()  # mapping
    hypotheses = seed_hypotheses(scope.protocol_type)
    orch.advance()  # hunting

    findings: list[Finding] = []
    for path in solidity_files:
        findings.extend(analyze_solidity(
            path.read_text(encoding="utf-8"), component=path.name))

    secret_hits = []
    for path in bundle_files:
        for hit in classify_bundle(path.read_text(encoding="utf-8")):
            entry = hit.to_dict()
            entry["file"] = path.name
            secret_hits.append(entry)
            if hit.classification == "secret":
                findings.append(Finding(
                    title=f"Secret credential shipped in frontend bundle ({hit.kind})",
                    severity="high", cwe="CWE-798",
                    component=f"{path.name}:{hit.line}",
                    root_cause=f"A {hit.kind} value is embedded in client-side "
                               "code where any visitor can extract it.",
                    impact="Anyone can extract and abuse the credential "
                           "within its granted permissions.",
                    remediation="Revoke and rotate the credential, move it "
                                "server-side, and ship only publishable keys.",
                    confidence=hit.confidence, evidence=f"redacted: {hit.redacted}",
                    detector="bundle-secret-classifier",
                    poc_steps=["Download the public JS bundle.",
                               f"Inspect line {hit.line} for the embedded value.",
                               "Confirm the value is a live credential with the "
                               "program team. Do not use it."],
                ))

    abi_functions = []
    for path in abi_files:
        abi_functions.extend(
            f.to_dict() for f in parse_abi(path.read_text(encoding="utf-8")))

    stored = []
    for finding in findings:
        dupes = find_duplicates(finding, tig)
        finding.status = "duplicate" if dupes else "unvalidated"
        tig.add_finding(finding)
        entry = finding.to_dict()
        entry["duplicate_of"] = [d.id for d, _ in dupes]
        stored.append(entry)

    orch.advance()  # validation
    gates = {str(f.id): validate(f).status for f in findings}
    tig.audit("cli", "analyze_complete", f"findings={len(findings)}")
    return {
        "scope": scope.to_dict(),
        "recon": recon,
        "hypotheses": [h.to_dict() for h in hypotheses],
        "findings": stored,
        "secret_hits": secret_hits,
        "abi_functions": abi_functions,
        "validator_gates": gates,
        "phase": orch.phase.value,
    }


def cmd_analyze(args: argparse.Namespace) -> int:
    scope = parse_scope_file(args.scope)
    subdomains: list[str] = []
    if args.subdomains:
        subdomains = Path(args.subdomains).read_text(
            encoding="utf-8").splitlines()
    with TIG(args.db) as tig:
        result = _analyze(
            scope, tig,
            [Path(p) for p in args.solidity],
            [Path(p) for p in args.bundle],
            [Path(p) for p in args.abi],
            subdomains, enable_crtsh=args.crtsh,
        )
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    _print_json({
        "findings": len(result["findings"]),
        "secret_hits": len(result["secret_hits"]),
        "abi_functions": len(result["abi_functions"]),
        "validator_gates": result["validator_gates"],
        "out": args.out,
    })
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    with TIG(args.db) as tig:
        finding = tig.get_finding(args.finding_id)
        if finding is None:
            print(f"no finding with id {args.finding_id}", file=sys.stderr)
            return 2
        if args.poc_file:
            finding.poc_evidence = Path(args.poc_file).read_text(encoding="utf-8")
        try:
            report = generate_report(finding, platform=args.platform,
                                     allow_draft=args.draft)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        tig.audit("cli", "report_generated",
                  f"finding={finding.id} platform={args.platform}")
    if args.out:
        Path(args.out).write_text(report)
        _print_json({"report": args.out, "finding_id": args.finding_id})
    else:
        print(report)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    root.mkdir(parents=True, exist_ok=True)
    (root / "scope.json").write_text(json.dumps(_EXAMPLE_SCOPE, indent=2) + "\n")
    (root / "DemoVault.sol").write_text(_DEMO_SOLIDITY)
    (root / "bundle.js").write_text(_DEMO_BUNDLE)
    scope = parse_scope_file(root / "scope.json")
    db_path = root / "sentinel.db"
    if db_path.exists():
        db_path.unlink()
    with TIG(db_path) as tig:
        result = _analyze(scope, tig, [root / "DemoVault.sol"],
                          [root / "bundle.js"], [],
                          ["app.example.com", "evil.other.com"],
                          enable_crtsh=False)
        # Attach local reproduction evidence to the first non-critical
        # finding so the demo exercises the full report path honestly:
        # this proves the detector result on the sample, nothing more.
        report_path = None
        for entry in result["findings"]:
            finding = tig.get_finding(entry["id"])
            if finding and finding.severity != "critical" \
                    and finding.confidence >= 0.70:
                finding.poc_evidence = (
                    "Local sample reproduction: ran `sentinel analyze` "
                    "against examples/DemoVault.sol in this demo directory; "
                    f"detector {finding.detector} flagged "
                    f"{finding.component}. Sample contract only, no live "
                    "target was touched."
                )
                report = generate_report(finding, platform="immunefi")
                report_path = root / "report.md"
                report_path.write_text(report)
                break
    (root / "analysis.json").write_text(json.dumps(result, indent=2) + "\n")
    _print_json({
        "demo_dir": str(root),
        "findings": len(result["findings"]),
        "finding_titles": [f["title"] for f in result["findings"]],
        "secret_hits": result["secret_hits"],
        "validator_gates": result["validator_gates"],
        "report": str(report_path) if report_path else None,
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create a workspace with example scope and TIG db")
    p.add_argument("directory")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scope-check", help="check domain/contract/chain against scope")
    p.add_argument("--scope", required=True)
    p.add_argument("--domain")
    p.add_argument("--contract")
    p.add_argument("--chain", type=int)
    p.set_defaults(func=cmd_scope_check)

    p = sub.add_parser("analyze", help="passive local analysis into the TIG")
    p.add_argument("--scope", required=True)
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--solidity", action="append", default=[])
    p.add_argument("--bundle", action="append", default=[])
    p.add_argument("--abi", action="append", default=[])
    p.add_argument("--subdomains", help="local file, one subdomain per line")
    p.add_argument("--crtsh", action="store_true",
                   help="explicitly enable crt.sh network fetch")
    p.add_argument("--out", help="write full analysis JSON here")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("report", help="generate a Markdown report for a finding")
    p.add_argument("--db", default="sentinel.db")
    p.add_argument("--finding-id", type=int, required=True)
    p.add_argument("--platform", choices=PLATFORMS, default="generic")
    p.add_argument("--poc-file", help="file containing PoC evidence text")
    p.add_argument("--draft", action="store_true",
                   help="render even if the validator gate blocks submission")
    p.add_argument("--out")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("demo", help="run the bundled sample end to end")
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
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
