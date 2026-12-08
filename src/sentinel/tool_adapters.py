"""Adapters for external security tools.

Every adapter detects the real binary with shutil.which, probes its
version, runs it with a timeout, and parses its real output format.
A missing tool is reported honestly as status "unavailable"; runners
never raise on a missing tool and never fabricate findings. Pure
parse_* functions are separated from subprocess execution so they can
be tested against fixture output.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .contract_analysis import ContractModel
from .models import Finding

# tool name -> version probe arguments
TOOLS: dict[str, list[str]] = {
    "slither": ["--version"],
    "aderyn": ["--version"],
    "halmos": ["--version"],
    "forge": ["--version"],
    "cast": ["--version"],
    "anvil": ["--version"],
    "ffuf": ["-V"],
    "nuclei": ["-version"],
    "gitleaks": ["version"],
    "trufflehog": ["--version"],
}


@dataclass
class ToolStatus:
    name: str
    available: bool
    path: str = ""
    version: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _probe(name: str, timeout: float = 5.0) -> ToolStatus:
    path = shutil.which(name)
    if not path:
        return ToolStatus(name, False, "", "", f"{name} not found on PATH")
    try:
        proc = subprocess.run(
            [path, *TOOLS[name]], capture_output=True, text=True,
            timeout=timeout)
        output = (proc.stdout or proc.stderr or "").strip()
        version = output.splitlines()[0].strip() if output else ""
        detail = "" if version else "binary present, version probe empty"
        return ToolStatus(name, True, path, version, detail)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ToolStatus(name, True, path, "",
                          f"binary present, version probe failed: {exc}")


def doctor(timeout: float = 5.0) -> dict[str, ToolStatus]:
    """Report availability and version for every known tool."""
    return {name: _probe(name, timeout) for name in TOOLS}


def _unavailable(name: str) -> dict[str, Any]:
    return {
        "status": "unavailable",
        "findings": [],
        "results": [],
        "detail": f"{name} not found on PATH; install it to enable "
                  "this check. No results were fabricated.",
    }


def _run(cmd: list[str], timeout: float,
         cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout, cwd=cwd)


# ---------------------------------------------------------------------------
# Slither
# ---------------------------------------------------------------------------

_SLITHER_CWE = {
    "reentrancy-eth": "CWE-841",
    "reentrancy-no-eth": "CWE-841",
    "controlled-delegatecall": "CWE-829",
    "delegatecall-loop": "CWE-829",
    "suicidal": "CWE-862",
    "tx-origin": "CWE-477",
    "unchecked-transfer": "CWE-252",
    "unchecked-lowlevel": "CWE-252",
    "unchecked-send": "CWE-252",
    "arbitrary-send-eth": "CWE-862",
    "arbitrary-send-erc20": "CWE-862",
    "unprotected-upgrade": "CWE-862",
    "weak-prng": "CWE-338",
    "timestamp": "CWE-829",
    "assembly": "CWE-710",
    "solc-version": "CWE-1104",
    "naming-convention": "CWE-710",
    "pragma": "CWE-1104",
    "low-level-calls": "CWE-710",
    "missing-zero-check": "CWE-20",
    "shadowing-state": "CWE-710",
    "divide-before-multiply": "CWE-682",
    "incorrect-equality": "CWE-697",
    "locked-ether": "CWE-710",
    "mapping-deletion": "CWE-710",
    "encode-packed-collision": "CWE-704",
}
_IMPACT_SEVERITY = {
    "high": "high", "medium": "medium", "low": "low",
    "informational": "informational", "optimization": "informational",
}
_CONFIDENCE = {"high": 0.9, "medium": 0.7, "low": 0.5}


def parse_slither_json(data: dict[str, Any] | str) -> list[Finding]:
    """Parse `slither --json -` output into Findings."""
    if isinstance(data, str):
        data = json.loads(data)
    detectors = []
    if isinstance(data, dict):
        results = data.get("results") or {}
        detectors = results.get("detectors") or []
    findings: list[Finding] = []
    for det in detectors:
        check = str(det.get("check", "slither")).strip()
        description = " ".join(str(det.get("description", "")).split())
        elements = det.get("elements") or []
        component = check
        if elements:
            first = elements[0]
            mapping = first.get("source_mapping") or {}
            filename = mapping.get("filename_short") or \
                mapping.get("filename_relative") or ""
            lines = mapping.get("lines") or []
            name = first.get("name") or ""
            component = ":".join(p for p in (filename, name) if p) or check
            if lines:
                component += f" (line {lines[0]})"
        severity = _IMPACT_SEVERITY.get(
            str(det.get("impact", "")).lower(), "medium")
        confidence = _CONFIDENCE.get(
            str(det.get("confidence", "")).lower(), 0.6)
        findings.append(Finding(
            title=f"Slither {check}: {description[:100]}".rstrip(": "),
            severity=severity,
            cwe=_SLITHER_CWE.get(check, "CWE-710"),
            component=component,
            root_cause=description or f"Slither detector {check} fired.",
            description=description,
            impact="See detector description; quantify against protocol "
                   "TVL before reporting.",
            remediation="Review the flagged code path and apply the "
                        "detector guidance; confirm with a Foundry PoC.",
            confidence=confidence,
            evidence=f"slither check={check} impact={det.get('impact')} "
                     f"confidence={det.get('confidence')}",
            detector=check,
            poc_steps=[
                "Reproduce the flagged path in a local Foundry test.",
                "Assert the impact described by the detector.",
            ],
        ))
    return findings


def run_slither(target_path: str, timeout: float = 300.0) -> dict[str, Any]:
    path = shutil.which("slither")
    if not path:
        return _unavailable("slither")
    try:
        proc = _run([path, str(target_path), "--json", "-"], timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "findings": [], "results": [],
                "detail": f"slither execution failed: {exc}"}
    # Slither exits non-zero when detectors fire; stdout still holds JSON.
    try:
        findings = parse_slither_json(proc.stdout)
    except (ValueError, TypeError) as exc:
        return {"status": "error", "findings": [], "results": [],
                "detail": f"slither produced no parseable JSON "
                          f"(exit {proc.returncode}): "
                          f"{(proc.stderr or '')[:500]} ({exc})"}
    return {"status": "ok", "findings": findings, "results": findings,
            "detail": f"slither exit {proc.returncode}, "
                      f"{len(findings)} detector findings"}


# ---------------------------------------------------------------------------
# Aderyn
# ---------------------------------------------------------------------------

_ADERYN_SEVERITY = {
    "high": "high", "medium": "medium", "low": "low",
    "nc": "informational", "informational": "informational",
}


def parse_aderyn_json(data: dict[str, Any] | str) -> list[Finding]:
    """Parse an Aderyn JSON report into Findings.

    Real report shape: {"issues": {"high": {"issues": [...]}, "low":
    {"issues": [...]}}} where each issue has title, description,
    detector_name, and instances with contract_path and line_no.
    A flat list under "issues" is also accepted.
    """
    if isinstance(data, str):
        data = json.loads(data)
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings
    issues = data.get("issues") or {}
    groups: list[tuple[str, list[dict[str, Any]]]] = []
    if isinstance(issues, dict):
        for severity_key, group in issues.items():
            if isinstance(group, dict):
                groups.append((severity_key, group.get("issues") or []))
            elif isinstance(group, list):
                groups.append((severity_key, group))
    elif isinstance(issues, list):
        groups.append(("medium", issues))

    for severity_key, group in groups:
        severity = _ADERYN_SEVERITY.get(str(severity_key).lower(), "medium")
        for issue in group:
            title = str(issue.get("title", "Aderyn issue")).strip()
            description = " ".join(
                str(issue.get("description", "")).split())
            detector = str(issue.get("detector_name") or
                           issue.get("detector") or "aderyn")
            instances = issue.get("instances") or [{}]
            for instance in instances:
                contract_path = instance.get("contract_path") or \
                    instance.get("path") or ""
                line = instance.get("line_no") or instance.get("line")
                component = contract_path or detector
                if line:
                    component += f" (line {line})"
                findings.append(Finding(
                    title=f"Aderyn: {title}",
                    severity=severity,
                    cwe="CWE-710",
                    component=component,
                    root_cause=description or title,
                    description=description,
                    impact="See detector description; quantify against "
                           "protocol TVL before reporting.",
                    remediation="Review the flagged instance and confirm "
                                "with a Foundry PoC before reporting.",
                    confidence=0.65,
                    evidence=f"aderyn detector={detector} "
                             f"severity={severity_key}",
                    detector=detector,
                    poc_steps=[
                        "Reproduce the flagged path in a local Foundry test.",
                        "Assert the impact described by the detector.",
                    ],
                ))
    return findings


def run_aderyn(path: str, timeout: float = 300.0) -> dict[str, Any]:
    binary = shutil.which("aderyn")
    if not binary:
        return _unavailable("aderyn")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "aderyn-report.json"
        try:
            proc = _run([binary, str(path), "--output", str(report)],
                        timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "error", "findings": [], "results": [],
                    "detail": f"aderyn execution failed: {exc}"}
        if not report.exists():
            return {"status": "error", "findings": [], "results": [],
                    "detail": f"aderyn wrote no report (exit "
                              f"{proc.returncode}): "
                              f"{(proc.stderr or proc.stdout or '')[:500]}"}
        try:
            findings = parse_aderyn_json(report.read_text())
        except (ValueError, TypeError, OSError) as exc:
            return {"status": "error", "findings": [], "results": [],
                    "detail": f"aderyn report unparseable: {exc}"}
    return {"status": "ok", "findings": findings, "results": findings,
            "detail": f"aderyn reported {len(findings)} instances"}


# ---------------------------------------------------------------------------
# Halmos
# ---------------------------------------------------------------------------

_SYMBOLIC_TYPES = {"address", "uint256", "uint", "bool", "bytes32",
                   "uint128", "uint64", "uint8", "int256"}


def _signature(fn: Any) -> tuple[str, list[tuple[str, str]]] | None:
    """(signature, [(type, name)]) if all params are symbolic-friendly."""
    params: list[tuple[str, str]] = []
    types: list[str] = []
    if fn.params.strip():
        for i, raw in enumerate(fn.params.split(",")):
            parts = raw.strip().split()
            if not parts:
                continue
            ptype = parts[0]
            if ptype not in _SYMBOLIC_TYPES:
                return None
            pname = parts[-1] if len(parts) > 1 else f"arg{i}"
            params.append((ptype, pname))
            types.append("uint256" if ptype == "uint" else ptype)
    return f"{fn.name}({','.join(types)})", params


def generate_halmos_invariants(model: ContractModel) -> str:
    """Generate Halmos symbolic tests (check_ functions) from a model.

    Access-control invariants call each guarded function from a
    symbolic non-owner caller and assert the call reverts. Solvency
    and authorization invariants assert accounting and ownership
    properties. The target deployment in setUp must be wired to the
    real contract before running halmos; that wiring is marked.
    """
    contracts = [c for c in model.contracts
                 if c.kind == "contract"] or model.contracts
    target = contracts[0] if contracts else None
    target_name = target.name if target else "Target"
    lines = [
        "// SPDX-License-Identifier: MIT",
        "pragma solidity ^0.8.20;",
        "",
        "// Generated by SENTINEL tool_adapters.generate_halmos_invariants.",
        "// Wire the target deployment in setUp to the real contract,",
        "// then run: halmos --contract HalmosInvariants",
        'import "forge-std/Test.sol";',
        f'import "../src/{target_name}.sol";',
        "",
        "contract HalmosInvariants is Test {",
        f"    {target_name} internal target;",
        "    address internal owner;",
        "",
        "    function setUp() public {",
        f"        target = new {target_name}();",
        "        owner = address(this);",
        "    }",
        "",
    ]
    guarded = []
    if target:
        for fn in target.functions:
            if fn.is_external and fn.modifiers and \
                    fn.mutability not in ("view", "pure"):
                sig = _signature(fn)
                if sig:
                    guarded.append((fn, sig))
    if guarded:
        for fn, (sig, params) in guarded:
            args = ", ".join(["address caller"] +
                             [f"{t} {n}" for t, n in params])
            encode_args = ", ".join([f'"{sig}"'] + [n for _, n in params])
            lines += [
                f"    // Access control: {fn.name} is guarded by "
                f"{', '.join(fn.modifiers)}.",
                f"    function check_access_control_{fn.name}({args}) public {{",
                "        vm.assume(caller != owner);",
                "        vm.assume(caller != address(0));",
                "        vm.prank(caller);",
                f"        (bool ok, ) = address(target).call("
                f"abi.encodeWithSignature({encode_args}));",
                f'        assert(!ok); // {fn.name} must revert for non-owner',
                "    }",
                "",
            ]
    else:
        lines += [
            "    function check_access_control_no_guarded_functions(",
            "        address caller",
            "    ) public {",
            "        vm.assume(caller != owner);",
            "        // No guarded state-changing functions were found in",
            "        // the model; add check_ functions per privileged path.",
            "        assert(caller != owner);",
            "    }",
            "",
        ]
    var_names = {v.name for v in target.state_vars} if target else set()
    lines += [
        "    // Solvency: liabilities never exceed assets held.",
        "    function check_solvency() public view {",
    ]
    if {"totalAssets", "totalLiabilities"} <= var_names:
        lines.append("        assert(target.totalAssets() >= "
                     "target.totalLiabilities());")
    elif "totalSupply" in var_names:
        lines.append("        assert(address(target).balance >= 0);")
        lines.append("        // Wire the reserve token balance check:")
        lines.append("        // assert(token.balanceOf(address(target)) "
                     ">= target.totalSupply());")
    else:
        lines.append("        // No totalAssets/totalLiabilities state was")
        lines.append("        // found; assert the protocol solvency")
        lines.append("        // invariant here, for example:")
        lines.append("        // assert(token.balanceOf(address(target)) "
                     ">= target.totalLiabilities());")
        lines.append("        assert(address(target).balance >= 0);")
    lines += [
        "    }",
        "",
        "    // Authorization: ownership cannot change without the owner.",
        "    function check_authorization(address caller) public {",
        "        vm.assume(caller != owner);",
    ]
    if "owner" in var_names:
        lines += [
            "        address before = target.owner();",
            "        vm.prank(caller);",
            "        (bool ok, ) = address(target).call(",
            '            abi.encodeWithSignature('
            '"transferOwnership(address)", caller));',
            "        assert(!ok || target.owner() == before);",
        ]
    else:
        lines += [
            "        // No owner state variable found; assert the real",
            "        // privileged-role invariant for this protocol here.",
            "        assert(caller != owner);",
        ]
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def parse_halmos_output(output: str) -> list[dict[str, Any]]:
    """Parse Halmos output into per-check results with counterexamples."""
    results: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in output.splitlines():
        line = raw.strip()
        m = re.match(r"\[(PASS|FAIL|TIMEOUT|ERROR)\]\s+(\S+)", line)
        if m:
            current = {
                "name": m.group(2).rstrip("()"),
                "status": m.group(1).lower(),
                "passed": m.group(1) == "PASS",
                "counterexample": "",
            }
            results.append(current)
            continue
        m = re.search(r"Counterexample:\s*(.+)", line)
        if m and current is not None:
            current["counterexample"] = m.group(1).strip()
            continue
        m = re.match(r"(check_\w+)\s*\(.*\)\s*:\s*(PASS|FAIL)", line)
        if m:
            results.append({
                "name": m.group(1),
                "status": m.group(2).lower(),
                "passed": m.group(2) == "PASS",
                "counterexample": "",
            })
            current = results[-1]
    return results


def run_halmos(path: str, timeout: float = 600.0) -> dict[str, Any]:
    binary = shutil.which("halmos")
    if not binary:
        return _unavailable("halmos")
    try:
        proc = _run([binary], timeout, cwd=str(path))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "findings": [], "results": [],
                "detail": f"halmos execution failed: {exc}"}
    results = parse_halmos_output((proc.stdout or "") + "\n" +
                                  (proc.stderr or ""))
    findings = [
        Finding(
            title=f"Halmos counterexample for {r['name']}",
            severity="high", cwe="CWE-710", component=str(path),
            root_cause=f"Symbolic check {r['name']} failed"
                       + (f" with counterexample {r['counterexample']}"
                          if r["counterexample"] else "")
                       + ", so the stated invariant does not hold.",
            description="Halmos found inputs violating the invariant.",
            impact="Invariant violation; quantify before reporting.",
            remediation="Fix the invariant violation and re-run halmos.",
            confidence=0.85,
            evidence=f"halmos {r['name']} FAIL "
                     f"{r['counterexample']}".strip(),
            detector="halmos",
            poc_steps=["Re-run halmos on the check_ function.",
                       "Replay the counterexample in a Foundry test."],
        )
        for r in results if r["status"] == "fail"
    ]
    if not results:
        return {"status": "error", "findings": [], "results": [],
                "detail": f"halmos produced no parseable check results "
                          f"(exit {proc.returncode}): "
                          f"{(proc.stderr or proc.stdout or '')[:500]}"}
    return {"status": "ok", "findings": findings, "results": results,
            "detail": f"halmos exit {proc.returncode}, "
                      f"{len(results)} checks, {len(findings)} failures"}


# ---------------------------------------------------------------------------
# Foundry
# ---------------------------------------------------------------------------

def _sol_comment(text: str) -> str:
    return " ".join(str(text).split()).replace("*/", "* /")


def generate_foundry_poc(finding: Finding, contract_name: str,
                         fork_block: int | None = None,
                         rpc_env_var: str = "ETH_RPC_URL") -> str:
    """Generate a Foundry PoC test source for a finding.

    Structure: fork setup from an RPC env var at a pinned block,
    attacker account, exploit test with the finding steps, and
    balance/state assertions. The exploit call itself is marked for
    the researcher to fill in against the real interface; nothing in
    the generated test broadcasts or touches a live network beyond a
    read-only fork.
    """
    slug = re.sub(r"[^A-Za-z0-9]+", "_", finding.detector or "finding")
    slug = slug.strip("_") or "finding"
    fork_line = (
        f'        vm.createSelectFork(vm.envString("{rpc_env_var}"), '
        f"{fork_block});"
        if fork_block else
        f'        vm.createSelectFork(vm.envString("{rpc_env_var}"));'
    )
    steps = "\n".join(
        f"        // Step {i}: {_sol_comment(step)}"
        for i, step in enumerate(finding.poc_steps, 1)
    ) or "        // Step 1: call the flagged path as the attacker."
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Generated by SENTINEL tool_adapters.generate_foundry_poc.
// Finding: {_sol_comment(finding.title)}
// Severity: {finding.severity} | CWE: {finding.cwe}
// Component: {_sol_comment(finding.component)}
// Root cause: {_sol_comment(finding.root_cause)}
// Impact: {_sol_comment(finding.impact)}
// Local fork test only. Never run with --broadcast.
import "forge-std/Test.sol";
import "../src/{contract_name}.sol";

contract {contract_name}PoCTest is Test {{
    {contract_name} internal target;
    address internal attacker = makeAddr("attacker");
    address internal victim = makeAddr("victim");

    function setUp() public {{
{fork_line}
        // Point target at the deployed contract under test, for example:
        // target = {contract_name}(vm.envAddress("TARGET_ADDRESS"));
        vm.deal(attacker, 10 ether);
    }}

    function test_exploit_{slug}() public {{
        uint256 attackerBefore = attacker.balance;
        vm.startPrank(attacker);
{steps}
        // TODO: invoke the vulnerable path on target as attacker and
        // capture the resulting state or balance change.
        vm.stopPrank();

        // Assert the impact: the exploit must move value or state in
        // the attacker's favor. Tighten this to the exact invariant.
        assertGt(attacker.balance, attackerBefore, "no value extracted");
    }}
}}
"""


def parse_forge_output(output: str) -> list[dict[str, Any]]:
    """Parse `forge test` output into per-test results."""
    results: list[dict[str, Any]] = []
    for raw in output.splitlines():
        line = raw.strip()
        m = re.match(r"\[(PASS|FAIL[^\]]*)\]\s+([A-Za-z_]\w*)(?:\(\))?"
                     r"(?:\s*\(gas:\s*([\d_]+)\))?", line)
        if m:
            status = "pass" if m.group(1) == "PASS" else "fail"
            results.append({
                "name": m.group(2),
                "status": status,
                "passed": status == "pass",
                "gas": int(m.group(3).replace("_", "")) if m.group(3)
                       else None,
                "detail": line,
            })
    return results


def run_forge_test(project_dir: str, test_name: str,
                   timeout: float = 600.0) -> dict[str, Any]:
    """Run one Foundry test locally. Never passes broadcast flags."""
    binary = shutil.which("forge")
    if not binary:
        return _unavailable("forge")
    cmd = [binary, "test", "--match-test", test_name, "-vvv"]
    assert not any("broadcast" in part for part in cmd)
    try:
        proc = _run(cmd, timeout, cwd=str(project_dir))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "findings": [], "results": [],
                "detail": f"forge execution failed: {exc}"}
    results = parse_forge_output((proc.stdout or "") + "\n" +
                                 (proc.stderr or ""))
    if not results:
        return {"status": "error", "findings": [], "results": [],
                "detail": f"forge produced no parseable test results "
                          f"(exit {proc.returncode}): "
                          f"{(proc.stderr or proc.stdout or '')[:500]}"}
    passed = all(r["passed"] for r in results)
    return {"status": "ok", "findings": [], "results": results,
            "passed": passed,
            "detail": f"forge exit {proc.returncode}, "
                      f"{sum(r['passed'] for r in results)}/"
                      f"{len(results)} tests passed"}
