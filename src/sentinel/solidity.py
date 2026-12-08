"""Solidity static heuristic detectors.

These are line/function-level heuristics, not a compiler or dataflow
analysis. Every finding carries a confidence score and must pass the
validator gate (reproducible PoC evidence) before it can be reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding

_GUARD_RE = re.compile(
    r"\b(onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGuardian|"
    r"initializer|reinitializer|onlyProxy|whenNotPaused)\b"
)
_FUNC_RE = re.compile(
    r"function\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)"
    r"(?P<attrs>[^{;]*)\{",
    re.DOTALL,
)


@dataclass
class _Function:
    name: str
    params: str
    attrs: str
    body: str
    line: int

    @property
    def is_external(self) -> bool:
        return bool(re.search(r"\b(public|external)\b", self.attrs))

    @property
    def is_guarded(self) -> bool:
        if _GUARD_RE.search(self.attrs):
            return True
        # Inline guard: require(msg.sender == owner ...) style checks.
        return bool(re.search(
            r"require\s*\([^)]*msg\.sender\s*==|if\s*\([^)]*msg\.sender\s*!=",
            self.body,
        ))


def _strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"),
                    source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", source)


def _functions(source: str) -> list[_Function]:
    funcs: list[_Function] = []
    for m in _FUNC_RE.finditer(source):
        depth, i = 1, m.end()
        while i < len(source) and depth:
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
            i += 1
        funcs.append(_Function(
            name=m.group("name"), params=m.group("params"),
            attrs=m.group("attrs"), body=source[m.end():i - 1],
            line=source.count("\n", 0, m.start()) + 1,
        ))
    return funcs


def _finding(detector: str, title: str, severity: str, cwe: str,
             component: str, root: str, impact: str, fix: str,
             confidence: float, evidence: str) -> Finding:
    return Finding(
        title=title, severity=severity, cwe=cwe, component=component,
        root_cause=root, description=root, impact=impact, remediation=fix,
        confidence=confidence, evidence=evidence, detector=detector,
        poc_steps=[
            "Deploy or fork the contract in a local test environment.",
            f"Call the flagged code path in {component} from an unprivileged account.",
            "Confirm the state change or value movement described in Impact.",
        ],
    )


def analyze_solidity(source: str, component: str = "contract") -> list[Finding]:
    clean = _strip_comments(source)
    findings: list[Finding] = []

    for fn in _functions(clean):
        where = f"{component}:{fn.name} (line {fn.line})"

        # Unprotected initializer
        if (re.match(r"initialize|init\b|__\w+_init", fn.name)
                and fn.is_external and not fn.is_guarded):
            findings.append(_finding(
                "unprotected-initializer",
                f"Unprotected initializer {fn.name} can be called by anyone",
                "critical", "CWE-862", where,
                f"{fn.name} is externally callable with no initializer or "
                "access-control modifier, so the first caller can set "
                "privileged state (for example the owner) on an "
                "uninitialized proxy or implementation.",
                "An attacker who initializes first gains privileged control, "
                "which typically leads to full fund loss.",
                "Add the `initializer` modifier (OpenZeppelin Initializable) "
                "or an equivalent one-time guard, and disable initializers "
                "on the implementation contract.",
                0.85, f"function {fn.name}({fn.params}){fn.attrs.strip()}",
            ))

        # tx.origin authentication
        if re.search(r"tx\.origin\s*(==|!=)|require\s*\([^)]*tx\.origin", fn.body):
            findings.append(_finding(
                "tx-origin-auth",
                f"tx.origin used for authorization in {fn.name}",
                "high", "CWE-477", where,
                "Authorization compares tx.origin instead of msg.sender, so "
                "a malicious intermediary contract can act with the "
                "victim's authority when the victim interacts with it.",
                "Phishing-style privilege escalation against privileged users.",
                "Replace tx.origin checks with msg.sender and explicit role checks.",
                0.9, "tx.origin comparison in function body",
            ))

        # Unchecked low-level call
        for m in re.finditer(r"\.call\s*(?:\{[^}]*\})?\s*\(", fn.body):
            stmt_start = max(fn.body.rfind(";", 0, m.start()),
                             fn.body.rfind("{", 0, m.start()),
                             fn.body.rfind("}", 0, m.start())) + 1
            prefix = fn.body[stmt_start:m.start()]
            if not re.search(r"(require|if|return|=|bool)", prefix):
                findings.append(_finding(
                    "unchecked-call",
                    f"Unchecked low-level call return value in {fn.name}",
                    "medium", "CWE-252", where,
                    "The boolean result of a low-level .call is discarded, so "
                    "a failed transfer or execution is treated as success.",
                    "Accounting can credit value that was never delivered, or "
                    "state can advance past a failed external step.",
                    "Capture the return value and revert on failure: "
                    "`(bool ok, ) = target.call(...); require(ok);`",
                    0.8, "bare .call(...) statement",
                ))
                break

        # delegatecall
        if ".delegatecall" in fn.body:
            user_controlled = any(
                re.search(rf"\b{re.escape(p.split()[-1])}\b\s*\.delegatecall", fn.body)
                for p in fn.params.split(",") if p.strip()
            )
            if user_controlled or not fn.is_guarded:
                findings.append(_finding(
                    "delegatecall",
                    f"delegatecall reachable without sufficient guard in {fn.name}",
                    "critical" if user_controlled else "high", "CWE-829", where,
                    "delegatecall executes foreign code in this contract's "
                    "storage context"
                    + (" with a caller-supplied target." if user_controlled
                       else " from an unguarded entry point."),
                    "Arbitrary storage overwrite, ownership takeover, and fund loss.",
                    "Restrict delegatecall to fixed, audited implementations "
                    "behind governance or timelock control; never accept a "
                    "caller-supplied target.",
                    0.9 if user_controlled else 0.7,
                    ".delegatecall in function body",
                ))

        # selfdestruct
        if "selfdestruct" in fn.body and fn.is_external and not fn.is_guarded:
            findings.append(_finding(
                "unguarded-selfdestruct",
                f"Unguarded selfdestruct in {fn.name}",
                "critical", "CWE-862", where,
                "Any caller can trigger selfdestruct, destroying the "
                "contract and force-sending its balance.",
                "Permanent loss of contract functionality and locked funds.",
                "Remove selfdestruct, or gate it behind governance with a timelock.",
                0.9, "selfdestruct in unguarded external function",
            ))

        # Missing zero-address check on address setters
        if re.match(r"set[A-Z_]", fn.name) and "address" in fn.params:
            for param in fn.params.split(","):
                parts = param.strip().split()
                if len(parts) >= 2 and parts[0] == "address":
                    pname = parts[-1]
                    assigns = re.search(
                        rf"\w+\s*=\s*{re.escape(pname)}\s*;", fn.body)
                    checks = re.search(
                        rf"{re.escape(pname)}\s*!=\s*address\(0\)|"
                        rf"address\(0\)\s*!=\s*{re.escape(pname)}", fn.body)
                    if assigns and not checks:
                        findings.append(_finding(
                            "missing-zero-address-check",
                            f"{fn.name} accepts the zero address",
                            "medium", "CWE-20", where,
                            f"{fn.name} stores the {pname} parameter without "
                            "rejecting address(0), so a mistaken or malicious "
                            "call can permanently break a dependency or "
                            "privileged role.",
                            "Protocol functions depending on the stored address "
                            "revert or route value to the zero address.",
                            f"Add `require({pname} != address(0), \"zero address\");` "
                            "before assignment.",
                            0.75, f"{fn.name} assigns {pname} unchecked",
                        ))

        # ERC-20 transfer() instead of safeTransfer()
        if re.search(r"(\b(token|asset|erc20|underlying)\w*|IERC20\s*\([^)]*\))"
                     r"\s*\.\s*transfer\s*\(",
                     fn.body, re.IGNORECASE) and "safeTransfer" not in fn.body:
            findings.append(_finding(
                "unsafe-erc20-transfer",
                f"Raw ERC-20 transfer() used in {fn.name}",
                "low", "CWE-252", where,
                "Raw transfer() does not handle tokens that return false or "
                "return nothing (for example USDT-style tokens), unlike "
                "SafeERC20.safeTransfer.",
                "Silent transfer failure or revert-based denial of service "
                "for non-standard tokens.",
                "Use SafeERC20.safeTransfer / safeTransferFrom and check results.",
                0.6, "token.transfer(...) without safeTransfer",
            ))

    return findings
