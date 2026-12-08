"""Solidity contract model parser and Web3 hunter detectors.

This is a structural, regex and brace-matching parser, not a compiler.
It builds enough of a contract model (contracts, functions, state
variables, events, modifiers, call graph, external calls, and a
state read/write approximation per function) to run detectors that
need cross-statement context, such as checks-effects-interactions
ordering. Every finding carries a confidence score and still has to
pass the validator gate with a reproducible PoC before reporting.

Detector classes already covered by sentinel.solidity (unprotected
initializer, unchecked call, missing zero-address check, unsafe ERC-20
transfer) are reused through analyze_solidity in analyze_contracts.
New classes live here. delegatecall, selfdestruct, and tx.origin are
implemented here in narrower form and de-duplicated against the
existing detectors when merging.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .models import Finding
from .solidity import analyze_solidity

_VISIBILITY = ("public", "external", "internal", "private")
_MUTABILITY = ("pure", "view", "payable")
_ATTR_KEYWORDS = {
    "public", "external", "internal", "private", "pure", "view",
    "payable", "virtual", "override", "immutable", "constant",
    "memory", "calldata", "storage", "indexed", "returns", "return",
}
_CALL_KEYWORDS = {
    "if", "for", "while", "require", "assert", "revert", "return",
    "keccak256", "sha256", "ripemd160", "ecrecover", "addmod",
    "mulmod", "selfdestruct", "address", "uint", "uint256", "int",
    "bytes", "bytes32", "bool", "string", "payable", "type", "abi",
    "block", "msg", "tx", "super", "this", "new", "delete", "emit",
    "unchecked", "assembly", "switch", "case", "function",
}
_GUARD_MODIFIERS = {
    "onlyOwner", "onlyRole", "onlyAdmin", "onlyGovernance",
    "onlyGuardian", "onlyProxy", "onlyTimelock", "onlyMultisig",
}
_EXTERNAL_METHODS = {
    "call", "delegatecall", "staticcall", "transfer", "send",
    "transferFrom", "approve", "mint", "burn", "swap",
    "swapExactTokensForTokens", "swapExactETHForTokens",
    "swapTokensForExactTokens", "latestRoundData", "getReserves",
    "balanceOf", "flashLoan", "deposit", "withdraw", "claim",
    "upgradeTo", "upgradeToAndCall",
}


@dataclass
class StateVar:
    name: str
    type: str
    visibility: str = ""
    line: int = 0


@dataclass
class EventModel:
    name: str
    params: str = ""
    line: int = 0


@dataclass
class ModifierModel:
    name: str
    params: str = ""
    body: str = ""
    line: int = 0
    contract: str = ""


@dataclass
class FunctionModel:
    name: str
    visibility: str = ""
    mutability: str = "nonpayable"
    modifiers: list[str] = field(default_factory=list)
    body: str = ""
    line: int = 0
    params: str = ""
    contract: str = ""

    @property
    def is_external(self) -> bool:
        return self.visibility in ("public", "external")

    @property
    def qualified(self) -> str:
        return f"{self.contract}.{self.name}" if self.contract else self.name

    def param_names(self) -> list[str]:
        names = []
        for param in self.params.split(","):
            parts = param.strip().split()
            if len(parts) >= 2 and parts[-1] not in _ATTR_KEYWORDS:
                names.append(parts[-1].strip("[]"))
        return names


@dataclass
class ContractInfo:
    name: str
    kind: str = "contract"
    inherits: list[str] = field(default_factory=list)
    functions: list[FunctionModel] = field(default_factory=list)
    state_vars: list[StateVar] = field(default_factory=list)
    events: list[EventModel] = field(default_factory=list)
    modifiers_defined: list[ModifierModel] = field(default_factory=list)
    line: int = 0
    source: str = ""

    def function(self, name: str) -> FunctionModel | None:
        for fn in self.functions:
            if fn.name == name:
                return fn
        return None


@dataclass
class ExternalCall:
    contract: str
    function: str
    kind: str
    expression: str = ""
    line: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ContractModel:
    contracts: list[ContractInfo] = field(default_factory=list)
    call_graph: dict[str, list[str]] = field(default_factory=dict)
    external_calls: list[ExternalCall] = field(default_factory=list)
    # qualified function name -> {"reads": [...], "writes": [...]}
    data_flow: dict[str, dict[str, list[str]]] = field(default_factory=dict)

    def contract(self, name: str) -> ContractInfo | None:
        for c in self.contracts:
            if c.name == name:
                return c
        return None

    def all_functions(self) -> list[FunctionModel]:
        return [fn for c in self.contracts for fn in c.functions]

    def summary(self) -> dict[str, Any]:
        return {
            "contracts": [
                {
                    "name": c.name,
                    "kind": c.kind,
                    "inherits": c.inherits,
                    "state_vars": [v.name for v in c.state_vars],
                    "events": [e.name for e in c.events],
                    "modifiers_defined": [m.name for m in c.modifiers_defined],
                    "functions": [
                        {
                            "name": fn.name,
                            "visibility": fn.visibility,
                            "mutability": fn.mutability,
                            "modifiers": fn.modifiers,
                            "line": fn.line,
                        }
                        for fn in c.functions
                    ],
                }
                for c in self.contracts
            ],
            "call_graph": self.call_graph,
            "external_calls": [e.to_dict() for e in self.external_calls],
            "data_flow": self.data_flow,
        }


def _strip_comments(source: str) -> str:
    source = re.sub(
        r"/\*.*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        source, flags=re.DOTALL,
    )
    return re.sub(r"//[^\n]*", "", source)


def _brace_span(text: str, open_idx: int) -> tuple[int, int]:
    """Return (body_start, index_after_closing_brace) for brace at open_idx."""
    depth = 0
    i = open_idx
    in_str: str | None = None
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in ("'", '"'):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return open_idx + 1, i + 1
        i += 1
    return open_idx + 1, len(text)


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _split_params(text: str, open_idx: int) -> tuple[str, int]:
    """Params inside parens at open_idx, and index after the closing paren."""
    depth = 0
    i = open_idx
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], i + 1
        i += 1
    return text[open_idx + 1:], len(text)


def _parse_attrs(attrs: str) -> tuple[str, str, list[str]]:
    attrs = re.sub(r"returns\s*\([^)]*\)", " ", attrs)
    visibility = ""
    mutability = "nonpayable"
    modifiers: list[str] = []
    for token in re.finditer(r"([A-Za-z_]\w*)\s*(\([^)]*\))?", attrs):
        name = token.group(1)
        if name in _VISIBILITY:
            visibility = name
        elif name in _MUTABILITY:
            mutability = name
        elif name in _ATTR_KEYWORDS:
            continue
        elif name not in modifiers:
            modifiers.append(name)
    return visibility, mutability, modifiers


_CONTRACT_RE = re.compile(
    r"\b(abstract\s+contract|contract|interface|library)\s+"
    r"([A-Za-z_]\w*)\s*(?:is\s+([^{]+?))?\s*\{"
)


def _parse_contract_body(info: ContractInfo, body: str, body_offset: int,
                         whole: str) -> None:
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        # Scan one top-level declaration: ends at ';' or at a '{' block.
        depth_paren = 0
        in_str: str | None = None
        j = i
        terminator = ""
        while j < n:
            ch = body[j]
            if in_str:
                if ch == "\\":
                    j += 2
                    continue
                if ch == in_str:
                    in_str = None
            elif ch in ("'", '"'):
                in_str = ch
            elif ch == "(":
                depth_paren += 1
            elif ch == ")":
                depth_paren -= 1
            elif depth_paren == 0 and ch in ";{":
                terminator = ch
                break
            j += 1
        if not terminator:
            break
        header = body[start:j].strip()
        line = _line_of(whole, body_offset + start)
        if terminator == "{":
            inner_start, after = _brace_span(body, j)
            inner = body[inner_start:after - 1]
            _classify_block(info, header, inner, line)
            i = after
        else:
            _classify_statement(info, header, line)
            i = j + 1


def _classify_block(info: ContractInfo, header: str, inner: str,
                    line: int) -> None:
    m = re.match(r"function\s+([A-Za-z_]\w*)\s*\(", header)
    if m:
        params, after = _split_params(header, header.index("(", m.start()))
        visibility, mutability, modifiers = _parse_attrs(header[after:])
        info.functions.append(FunctionModel(
            name=m.group(1), visibility=visibility, mutability=mutability,
            modifiers=modifiers, body=inner, line=line, params=params,
            contract=info.name,
        ))
        return
    m = re.match(r"(constructor|fallback|receive)\s*\(", header)
    if m:
        params, after = _split_params(header, header.index("(", m.start()))
        visibility, mutability, modifiers = _parse_attrs(header[after:])
        info.functions.append(FunctionModel(
            name=m.group(1), visibility=visibility or "public",
            mutability=mutability, modifiers=modifiers, body=inner,
            line=line, params=params, contract=info.name,
        ))
        return
    m = re.match(r"modifier\s+([A-Za-z_]\w*)\s*(\()?", header)
    if m:
        params = ""
        if m.group(2):
            params, _ = _split_params(header, header.index("(", m.start()))
        info.modifiers_defined.append(ModifierModel(
            name=m.group(1), params=params, body=inner, line=line,
            contract=info.name,
        ))
        return
    # struct / enum / other blocks carry no functions we model.


def _classify_statement(info: ContractInfo, header: str, line: int) -> None:
    if not header:
        return
    m = re.match(r"event\s+([A-Za-z_]\w*)\s*\((.*)\)\s*$", header, re.DOTALL)
    if m:
        info.events.append(EventModel(m.group(1), m.group(2).strip(), line))
        return
    if re.match(r"(error|using|type)\b", header):
        return
    m = re.match(r"function\s+([A-Za-z_]\w*)\s*\(", header)
    if m:  # interface declaration, no body
        params, after = _split_params(header, header.index("(", m.start()))
        visibility, mutability, modifiers = _parse_attrs(header[after:])
        info.functions.append(FunctionModel(
            name=m.group(1), visibility=visibility or "external",
            mutability=mutability, modifiers=modifiers, body="",
            line=line, params=params, contract=info.name,
        ))
        return
    # State variable: drop initializer (a lone "=", not mapping "=>"
    # or comparison), last identifier is the name.
    decl = re.split(r"(?<![=!<>])=(?![=>])", header, maxsplit=1)[0].strip()
    tokens = re.findall(r"[A-Za-z_]\w*(?:\s*\[[^\]]*\])?", decl)
    if len(tokens) < 2:
        return
    name = re.sub(r"\s*\[.*\]$", "", tokens[-1]).strip()
    if name in _ATTR_KEYWORDS:
        return
    visibility = next((t for t in tokens if t in _VISIBILITY), "")
    type_tokens = [t for t in tokens[:-1] if t not in _VISIBILITY
                   and t not in ("immutable", "constant", "override")]
    info.state_vars.append(StateVar(
        name=name, type=" ".join(type_tokens), visibility=visibility,
        line=line,
    ))


def parse_solidity(source: str) -> ContractModel:
    """Parse Solidity source into a ContractModel (structural, not a compiler)."""
    clean = _strip_comments(source)
    model = ContractModel()
    for m in _CONTRACT_RE.finditer(clean):
        kind = "contract" if "contract" in m.group(1) else m.group(1)
        inherits = []
        if m.group(3):
            inherits = [p.strip().split("(")[0].strip()
                        for p in m.group(3).split(",") if p.strip()]
        info = ContractInfo(
            name=m.group(2), kind=kind, inherits=inherits,
            line=_line_of(clean, m.start()),
        )
        inner_start, after = _brace_span(clean, m.end() - 1)
        _parse_contract_body(info, clean[inner_start:after - 1],
                             inner_start, clean)
        model.contracts.append(info)

    for contract in model.contracts:
        var_names = [v.name for v in contract.state_vars]
        for fn in contract.functions:
            called: list[str] = []
            for cm in re.finditer(r"(?:\.|\b)([A-Za-z_]\w*)\s*(?:\{[^}]*\})?\s*\(",
                                  fn.body):
                name = cm.group(1)
                if name in _CALL_KEYWORDS or name == fn.name:
                    continue
                if name not in called:
                    called.append(name)
            model.call_graph[fn.qualified] = called

            for em in re.finditer(
                    r"([A-Za-z_]\w*(?:\([^)]*\))?)\s*\.\s*([A-Za-z_]\w*)\s*"
                    r"(?:\{[^}]*\})?\s*\(", fn.body):
                if em.group(2) in _EXTERNAL_METHODS:
                    model.external_calls.append(ExternalCall(
                        contract=contract.name, function=fn.name,
                        kind=em.group(2),
                        expression=em.group(0).strip()[:120],
                        line=fn.line + fn.body.count("\n", 0, em.start()),
                    ))

            reads: list[str] = []
            writes: list[str] = []
            for var in var_names:
                write_re = re.compile(
                    rf"\b{re.escape(var)}\b\s*(?:\[[^\]]*\])?\s*"
                    rf"(?:\+\+|--|\+=|-=|\*=|/=|=(?!=))|"
                    rf"\bdelete\s+{re.escape(var)}\b|"
                    rf"\b{re.escape(var)}\s*\.\s*(?:push|pop)\s*\(")
                if write_re.search(fn.body):
                    writes.append(var)
                # A read is any occurrence that is not only the write target.
                occurrences = len(re.findall(rf"\b{re.escape(var)}\b", fn.body))
                if occurrences > (1 if var in writes else 0):
                    reads.append(var)
            model.data_flow[fn.qualified] = {"reads": reads, "writes": writes}
    return model


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------

def _finding(detector: str, title: str, severity: str, cwe: str,
             component: str, root: str, impact: str, fix: str,
             confidence: float, evidence: str) -> Finding:
    return Finding(
        title=title, severity=severity, cwe=cwe, component=component,
        root_cause=root, description=root, impact=impact,
        remediation=fix, confidence=confidence, evidence=evidence,
        detector=detector,
        poc_steps=[
            "Deploy or fork the contract in a local Foundry test.",
            f"Call the flagged code path in {component} from an "
            "unprivileged attacker account.",
            "Assert the state change or value movement described in Impact.",
        ],
    )


def _where(contract: ContractInfo, fn: FunctionModel) -> str:
    prefix = f"{contract.source}:" if contract.source else ""
    return f"{prefix}{contract.name}.{fn.name} (line {fn.line})"


def _is_guarded(fn: FunctionModel) -> bool:
    if _GUARD_MODIFIERS & set(fn.modifiers):
        return True
    return bool(re.search(
        r"require\s*\([^)]*msg\.sender\s*==|if\s*\([^)]*msg\.sender\s*!=",
        fn.body))


_EXTERNAL_CALL_RE = re.compile(
    r"\.\s*(call|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\(|"
    r"\.\s*(transfer|send)\s*\(|"
    r"\b\w+\s*\.\s*(transferFrom|transfer)\s*\(")


def detect_reentrancy(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        var_names = [v.name for v in contract.state_vars]
        for fn in contract.functions:
            if not fn.is_external or fn.mutability in ("view", "pure"):
                continue
            if "nonReentrant" in fn.modifiers:
                continue
            call = _EXTERNAL_CALL_RE.search(fn.body)
            if not call:
                continue
            write_after = None
            for var in var_names:
                wm = re.search(
                    rf"\b{re.escape(var)}\b\s*(?:\[[^\]]*\])?\s*"
                    rf"(?:\+\+|--|\+=|-=|\*=|/=|=(?!=))",
                    fn.body[call.end():])
                if wm:
                    write_after = var
                    break
            if write_after is None:
                continue
            findings.append(_finding(
                "reentrancy",
                f"Reentrancy: external call before state write in {fn.name}",
                "high", "CWE-841", _where(contract, fn),
                f"{fn.name} makes an external call and only afterwards "
                f"writes state variable {write_after}, with no "
                "nonReentrant guard. A malicious receiver can re-enter "
                "while the pre-call state is still live and repeat the "
                "withdrawal or claim.",
                "Repeated withdrawal or claim against a single balance, "
                "draining funds held for other users.",
                "Apply checks-effects-interactions: write "
                f"{write_after} before the external call, and add a "
                "nonReentrant modifier (OpenZeppelin ReentrancyGuard).",
                0.8, f"external call precedes write to {write_after}",
            ))
    return findings


def detect_oracle_staleness(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            if "latestRoundData" not in fn.body:
                continue
            updated_checked = bool(re.search(
                r"(require|if|revert)[^;{}]*updatedAt|"
                r"block\.timestamp\s*-\s*updatedAt|"
                r"updatedAt\s*[<>=!]", fn.body))
            round_checked = bool(re.search(
                r"answeredInRound\s*[<>=!]|answeredInRound\s*>=\s*roundId",
                fn.body))
            if updated_checked and round_checked:
                continue
            missing = []
            if not updated_checked:
                missing.append("updatedAt freshness")
            if not round_checked:
                missing.append("answeredInRound completeness")
            findings.append(_finding(
                "oracle-staleness",
                f"Chainlink latestRoundData without {' and '.join(missing)} "
                f"check in {fn.name}",
                "high", "CWE-754", _where(contract, fn),
                f"{fn.name} consumes latestRoundData without validating "
                f"{' and '.join(missing)}, so a stale or incomplete round "
                "price is treated as current.",
                "Borrowing, liquidation, or minting against a stale price, "
                "creating bad debt or undercollateralized positions.",
                "Require updatedAt within the feed heartbeat "
                "(block.timestamp - updatedAt <= MAX_STALENESS), require "
                "answeredInRound >= roundId, and require answer > 0.",
                0.8, "latestRoundData with missing staleness checks",
            ))
    return findings


def detect_flash_loan_spot_price(model: ContractModel) -> list[Finding]:
    findings = []
    pricing = re.compile(
        r"price|value|collateral|borrow|liquidat|quote|rate|worth",
        re.IGNORECASE)
    for contract in model.contracts:
        for fn in contract.functions:
            spot = re.search(r"\bgetReserves\s*\(|\bbalanceOf\s*\(", fn.body)
            if not spot:
                continue
            if not pricing.search(fn.name + " " + fn.body):
                continue
            if re.search(r"twap|chainlink|latestRoundData|oracle|"
                         r"observe\s*\(|consult\s*\(", fn.body, re.IGNORECASE):
                continue
            source = "getReserves" if "getReserves" in fn.body else "balanceOf"
            findings.append(_finding(
                "flash-loan-spot-price",
                f"Spot price from {source} used for pricing in {fn.name}",
                "critical", "CWE-682", _where(contract, fn),
                f"{fn.name} derives a price or collateral value from "
                f"instantaneous {source} state. A flash loan can move "
                "that state within one transaction, so the price is "
                "attacker-controlled at the moment it is consumed.",
                "Flash-loan price manipulation to borrow, mint, or "
                "liquidate against a fabricated valuation and extract "
                "protocol funds in one transaction.",
                "Price from a manipulation-resistant source: a Chainlink "
                "feed with staleness checks or a sufficiently long TWAP, "
                "never instantaneous reserves or token balances.",
                0.75, f"{source} feeding pricing logic with no TWAP/oracle",
            ))
    return findings


def detect_reward_same_tx(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            if not re.match(r"(claim|harvest|getReward|collectReward)",
                            fn.name):
                continue
            pays = re.search(
                r"\.\s*(transfer|mint|call|send)\s*(?:\{[^}]*\})?\s*\(|"
                r"safeTransfer", fn.body)
            if not pays:
                continue
            if re.search(r"block\.timestamp|lastClaim|lock|cooldown|"
                         r"vesting|unlock|epoch|claimTime|startTime",
                         fn.body, re.IGNORECASE):
                continue
            findings.append(_finding(
                "reward-same-tx",
                f"Reward claim {fn.name} has no lock or timestamp gate",
                "high", "CWE-841", _where(contract, fn),
                f"{fn.name} pays rewards with no lock period, cooldown, "
                "or timestamp check, so an attacker can deposit, claim, "
                "and withdraw in the same transaction (or with flash "
                "loaned stake) and harvest rewards meant for long-term "
                "stakers.",
                "Reward pool drained by same-transaction or flash-loan "
                "staking, diluting or stealing honest stakers' rewards.",
                "Gate claims on elapsed time, for example "
                "require(block.timestamp >= lastClaim[msg.sender] + "
                "COOLDOWN) and update lastClaim on claim, or accrue "
                "rewards by time-weighted stake.",
                0.7, "claim pays out with no lock/timestamp reference",
            ))
    return findings


def detect_upgrade_auth(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            is_upgrade = fn.name in ("upgradeTo", "upgradeToAndCall") or \
                bool(re.search(r"_upgradeTo\s*\(|_setImplementation\s*\(",
                               fn.body))
            if not is_upgrade or not fn.body:
                continue
            if fn.modifiers or _is_guarded(fn):
                continue
            if re.search(r"timelock|delay|queue|eta\b", fn.body,
                         re.IGNORECASE):
                continue
            findings.append(_finding(
                "upgrade-auth",
                f"Upgrade entry point {fn.name} has no modifier or timelock",
                "critical", "CWE-862", _where(contract, fn),
                f"{fn.name} can replace the implementation but carries "
                "no access-control modifier and no timelock delay, so "
                "any caller can point the proxy at attacker code.",
                "Full protocol takeover: arbitrary storage writes and "
                "fund drainage through a malicious implementation.",
                "Gate upgrades behind onlyOwner or a governance role "
                "plus a timelock, for example "
                "function upgradeTo(address impl) external onlyOwner "
                "with execution delayed through TimelockController.",
                0.85, "upgrade function with empty modifier list",
            ))
    return findings


def _ecrecover_functions(model: ContractModel):
    for contract in model.contracts:
        for fn in contract.functions:
            if "ecrecover" in fn.body:
                yield contract, fn


def detect_bridge_single_signer(model: ContractModel) -> list[Finding]:
    findings = []
    for contract, fn in _ecrecover_functions(model):
        context = (contract.name + " " + fn.name + " " + fn.body).lower()
        if not re.search(r"bridge|validator|signer|relayer|guardian",
                         context):
            continue
        if re.search(r"threshold|quorum|signatures\s*\[|"
                     r"validCount|count\s*>=\s*\w+|requiredSignatures",
                     fn.body):
            continue
        findings.append(_finding(
            "bridge-single-signer",
            f"Bridge message accepted from a single signer in {fn.name}",
            "critical", "CWE-862", _where(contract, fn),
            f"{fn.name} verifies one ecrecover signature against a "
            "single validator or signer with no threshold or quorum "
            "check, so one compromised or malicious key can forge "
            "cross-chain messages.",
            "Forged mint or unlock messages draining bridged assets.",
            "Require a threshold of distinct validator signatures, "
            "for example count valid signers and "
            "require(validCount >= threshold), with signer set rotation "
            "behind governance.",
            0.75, "single ecrecover check, no threshold logic",
        ))
    return findings


def detect_mev_slippage(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            if "swap" not in fn.body.lower() and "swap" not in fn.name.lower():
                continue
            issues = []
            if re.search(r"amountOutMin\w*\s*[:=]\s*0\b", fn.body) or \
                    re.search(r"swap\w*\s*\([^)]*,\s*0\s*,", fn.body):
                issues.append("amountOutMin of 0")
            if re.search(r"deadline\w*\s*[:=]\s*block\.timestamp", fn.body) or \
                    re.search(r"swap\w*\s*\([^)]*block\.timestamp\s*\)",
                              fn.body):
                issues.append("deadline set to block.timestamp")
            if not issues:
                continue
            findings.append(_finding(
                "mev-slippage-deadline",
                f"Swap in {fn.name} uses {' and '.join(issues)}",
                "medium", "CWE-682", _where(contract, fn),
                f"{fn.name} executes a swap with {' and '.join(issues)}, "
                "giving the trade no slippage bound and no meaningful "
                "expiry, so it can be sandwiched or held and executed "
                "at a stale, unfavorable price.",
                "MEV sandwich extraction or execution at a manipulated "
                "price, losing user or protocol funds on every swap.",
                "Pass a caller-supplied amountOutMin computed from a "
                "quoted price with a slippage tolerance, and a real "
                "deadline such as block.timestamp + 300 supplied by "
                "the caller, never 0 or block.timestamp itself.",
                0.8, "; ".join(issues),
            ))
    return findings


def detect_modifier_flaw(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for mod in contract.modifiers_defined:
            always_true = bool(re.search(
                r"\|\|\s*true\b|\btrue\s*\|\||require\s*\(\s*true\s*\)",
                mod.body))
            has_check = bool(re.search(
                r"require\s*\(|if\s*\([^)]*\)\s*(revert|return)|revert\b",
                mod.body))
            access_named = bool(re.match(r"only[A-Z]|is[A-Z]|when[A-Z]",
                                         mod.name))
            if always_true:
                severity, confidence = "high", 0.9
                root = (f"Modifier {mod.name} contains an always-true "
                        "condition (|| true or require(true)), so the "
                        "guard it appears to enforce never reverts.")
            elif access_named and not has_check:
                severity, confidence = "high", 0.7
                root = (f"Access-control modifier {mod.name} performs no "
                        "require, revert, or conditional check before "
                        "the function body, so it guards nothing.")
            else:
                continue
            prefix = f"{contract.source}:" if contract.source else ""
            findings.append(_finding(
                "access-control-modifier-flaw",
                f"Flawed access-control modifier {mod.name}",
                severity, "CWE-862",
                f"{prefix}{contract.name}.{mod.name} (line {mod.line})",
                root,
                "Every function relying on this modifier is effectively "
                "unguarded, exposing privileged operations to anyone.",
                "Implement a real check, for example "
                "require(msg.sender == owner, \"not owner\"); _; and "
                "remove any always-true branch.",
                confidence, f"modifier {mod.name} body: "
                + " ".join(mod.body.split())[:120],
            ))
    return findings


def detect_approve_race(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            m = re.search(r"\.\s*approve\s*\(\s*([^,]+),\s*([^)]+)\)", fn.body)
            if not m:
                continue
            amount = m.group(2).strip()
            if amount == "0" or "forceApprove" in fn.body or \
                    "increaseAllowance" in fn.body:
                continue
            if re.search(r"\.\s*approve\s*\([^,]+,\s*0\s*\)", fn.body):
                continue
            findings.append(_finding(
                "erc20-approve-race",
                f"ERC-20 approve race in {fn.name}",
                "low", "CWE-362", _where(contract, fn),
                f"{fn.name} sets a non-zero allowance with approve "
                "without first resetting it to zero. A spender can "
                "front-run the change and spend both the old and the "
                "new allowance.",
                "Spender extracts up to old plus new allowance instead "
                "of the intended amount.",
                "Reset to zero first, or use SafeERC20.forceApprove / "
                "increaseAllowance and decreaseAllowance.",
                0.6, f"approve(..., {amount}) with no zero reset",
            ))
    return findings


def detect_delegatecall_user_input(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            if ".delegatecall" not in fn.body:
                continue
            user = [p for p in fn.param_names()
                    if re.search(rf"\b{re.escape(p)}\b\s*\.delegatecall",
                                 fn.body)]
            if not user:
                continue
            findings.append(_finding(
                "delegatecall-user-input",
                f"delegatecall to caller-supplied target in {fn.name}",
                "critical", "CWE-829", _where(contract, fn),
                f"{fn.name} delegatecalls the caller-supplied address "
                f"{user[0]}, executing arbitrary code in this contract's "
                "storage context.",
                "Arbitrary storage overwrite, ownership takeover, and "
                "complete fund loss.",
                "Never accept a delegatecall target from the caller. "
                "Pin it to a fixed audited implementation behind "
                "governance and a timelock.",
                0.9, f"{user[0]}.delegatecall(...)",
            ))
    return findings


def detect_selfdestruct(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            if "selfdestruct" in fn.body and fn.is_external \
                    and not _is_guarded(fn):
                findings.append(_finding(
                    "unguarded-selfdestruct",
                    f"Unguarded selfdestruct in {fn.name}",
                    "critical", "CWE-862", _where(contract, fn),
                    "Any caller can trigger selfdestruct, destroying the "
                    "contract and force-sending its balance.",
                    "Permanent loss of contract functionality and locked "
                    "funds.",
                    "Remove selfdestruct, or gate it behind governance "
                    "with a timelock.",
                    0.9, "selfdestruct in unguarded external function",
                ))
    return findings


def detect_tx_origin(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        for fn in contract.functions:
            if re.search(r"tx\.origin\s*(==|!=)|require\s*\([^)]*tx\.origin",
                         fn.body):
                findings.append(_finding(
                    "tx-origin-auth",
                    f"tx.origin used for authorization in {fn.name}",
                    "high", "CWE-477", _where(contract, fn),
                    "Authorization compares tx.origin instead of "
                    "msg.sender, so a malicious intermediary contract "
                    "can act with the victim's authority.",
                    "Phishing-style privilege escalation against "
                    "privileged users.",
                    "Replace tx.origin checks with msg.sender and "
                    "explicit role checks.",
                    0.9, "tx.origin comparison in function body",
                ))
    return findings


def detect_signature_replay(model: ContractModel) -> list[Finding]:
    findings = []
    for contract, fn in _ecrecover_functions(model):
        has_nonce = bool(re.search(r"nonce|usedHashes|executed\s*\[|"
                                   r"processed\s*\[", fn.body + " " +
                                   " ".join(v.name for v in
                                            contract.state_vars),
                                   re.IGNORECASE))
        has_domain = bool(re.search(
            r"DOMAIN_SEPARATOR|domainSeparator|EIP712|block\.chainid|"
            r"chainId", fn.body))
        if has_nonce and has_domain:
            continue
        missing = []
        if not has_nonce:
            missing.append("a nonce or used-hash registry")
        if not has_domain:
            missing.append("a domain separator binding chain and contract")
        findings.append(_finding(
            "signature-replay",
            f"Signature verification in {fn.name} lacks "
            f"{' and '.join(missing)}",
            "high" if len(missing) == 2 else "medium", "CWE-294",
            _where(contract, fn),
            f"{fn.name} recovers a signer with ecrecover but the signed "
            f"payload is not bound by {' and '.join(missing)}, so a "
            "captured signature can be replayed, including across "
            "chains or deployments when no domain separator exists.",
            "Repeated execution of a signed action such as a claim, "
            "mint, or unlock, draining funds with one signature.",
            "Use EIP-712 typed data with a domain separator containing "
            "chainId and verifyingContract, include a per-signer nonce "
            "in the struct hash, and mark it used before execution.",
            0.75, "ecrecover with missing " + " and ".join(missing),
        ))
    return findings


_VALUE_FUNCTIONS = re.compile(
    r"^(withdraw|claim|deposit|mint|burn|swap|bridge|unlock|redeem|"
    r"harvest|stake|unstake)", re.IGNORECASE)


def detect_missing_pause(model: ContractModel) -> list[Finding]:
    findings = []
    for contract in model.contracts:
        if contract.kind in ("interface", "library"):
            continue
        value_fns = [fn for fn in contract.functions
                     if fn.is_external and _VALUE_FUNCTIONS.match(fn.name)]
        if len(value_fns) < 2:
            continue
        surface = " ".join(
            [c for c in contract.inherits]
            + [m.name for m in contract.modifiers_defined]
            + [v.name for v in contract.state_vars]
            + [fn.name for fn in contract.functions]
            + [mod for fn in contract.functions for mod in fn.modifiers])
        if re.search(r"paus|guardian", surface, re.IGNORECASE):
            continue
        prefix = f"{contract.source}:" if contract.source else ""
        findings.append(_finding(
            "missing-pause-guardian",
            f"{contract.name} moves value with no pause or guardian",
            "informational", "CWE-693",
            f"{prefix}{contract.name} (line {contract.line})",
            f"{contract.name} exposes value-moving functions "
            f"({', '.join(fn.name for fn in value_fns[:4])}) but has no "
            "pause mechanism or guardian role, so there is no emergency "
            "stop if an exploit is in progress.",
            "An active exploit cannot be halted, increasing loss "
            "before a fix or upgrade can land.",
            "Add a guardian-gated pause, for example OpenZeppelin "
            "Pausable with whenNotPaused on value-moving entry points "
            "and a multisig guardian able to pause quickly.",
            0.45, "no pause/guardian surface in contract model",
        ))
    return findings


DETECTORS = (
    detect_reentrancy,
    detect_oracle_staleness,
    detect_flash_loan_spot_price,
    detect_reward_same_tx,
    detect_upgrade_auth,
    detect_bridge_single_signer,
    detect_mev_slippage,
    detect_modifier_flaw,
    detect_approve_race,
    detect_delegatecall_user_input,
    detect_selfdestruct,
    detect_tx_origin,
    detect_signature_replay,
    detect_missing_pause,
)


def run_detectors(model: ContractModel) -> list[Finding]:
    findings: list[Finding] = []
    for detector in DETECTORS:
        findings.extend(detector(model))
    return findings


# ---------------------------------------------------------------------------
# Merging, cross-validation, ranking
# ---------------------------------------------------------------------------

_CLASS_ALIASES = {
    "reentrancy-eth": "reentrancy",
    "reentrancy-no-eth": "reentrancy",
    "reentrancy-benign": "reentrancy",
    "controlled-delegatecall": "delegatecall",
    "delegatecall-user-input": "delegatecall",
    "suicidal": "selfdestruct",
    "unguarded-selfdestruct": "selfdestruct",
    "tx-origin": "tx-origin-auth",
    "arbitrary-send-eth": "access-control",
    "unchecked-transfer": "unchecked-call",
    "unchecked-lowlevel": "unchecked-call",
}


def finding_class(finding: Finding) -> str:
    key = (finding.detector or finding.title).strip().lower()
    key = re.sub(r"[^a-z0-9]+", "-", key).strip("-")
    return _CLASS_ALIASES.get(key, key)


def _component_tokens(component: str) -> set[str]:
    return {t for t in re.findall(r"[A-Za-z_]\w*", component)
            if t not in ("line", "sol")}


def _same_component(a: Finding, b: Finding) -> bool:
    ta, tb = _component_tokens(a.component), _component_tokens(b.component)
    return bool(ta & tb)


def analyze_contracts(
    sources: dict[str, str],
    tool_findings: list[Finding] | None = None,
) -> list[Finding]:
    """Analyze named sources, merge existing and new detectors, and
    cross-validate against external tool findings.

    A tool finding in the same class and component as a hunter finding
    boosts that finding's confidence instead of duplicating it. Tool
    findings with no hunter match are included as-is.
    """
    merged: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(finding: Finding) -> None:
        key = (finding_class(finding),
               " ".join(sorted(_component_tokens(finding.component))))
        # Existing solidity.py delegatecall/selfdestruct/tx.origin and
        # the narrower detectors here describe the same issue in the
        # same function; keep the first (existing) one.
        if key in seen:
            return
        seen.add(key)
        merged.append(finding)

    for name, source in sources.items():
        for finding in analyze_solidity(source, name):
            add(finding)
        model = parse_solidity(source)
        for contract in model.contracts:
            contract.source = name
        for finding in run_detectors(model):
            add(finding)

    for tool_finding in tool_findings or []:
        match = next(
            (f for f in merged
             if finding_class(f) == finding_class(tool_finding)
             and _same_component(f, tool_finding)),
            None)
        if match is not None:
            match.confidence = min(0.98, match.confidence + 0.15)
            note = (f"cross-validated by {tool_finding.detector or 'tool'}"
                    f" ({tool_finding.component})")
            match.evidence = (match.evidence + "; " + note).strip("; ")
        else:
            add(tool_finding)
    return merged


_SEVERITY_WEIGHTS = {
    "critical": 10.0, "high": 7.5, "medium": 4.0,
    "low": 1.5, "informational": 0.5,
}


def rank_hypotheses(findings: list[Finding], tvl_usd: float = 0.0,
                    bounty_cap_usd: float = 0.0) -> list[dict[str, Any]]:
    """Rank findings by severity weight x confidence x value at risk.

    Value at risk is min(tvl, bounty cap); the score is normalized to
    0..1 against the bounty cap when one is given.
    """
    tvl = max(0.0, float(tvl_usd or 0.0))
    cap = max(0.0, float(bounty_cap_usd or 0.0))
    value = min(tvl, cap) if cap else tvl
    denominator = cap or tvl or 1.0
    ranked = []
    for finding in findings:
        weight = _SEVERITY_WEIGHTS.get(finding.severity, 0.5)
        score = (weight / 10.0) * finding.confidence * (value / denominator)
        ranked.append({
            "finding": finding,
            "title": finding.title,
            "severity": finding.severity,
            "detector": finding.detector,
            "component": finding.component,
            "severity_weight": weight,
            "confidence": finding.confidence,
            "value_at_risk_usd": value,
            "score": round(score, 6),
        })
    return sorted(ranked, key=lambda r: r["score"], reverse=True)
