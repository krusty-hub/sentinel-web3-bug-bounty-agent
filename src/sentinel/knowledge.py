"""Curated security knowledge packs as data, plus render and search.

The packs are plain data structures so detectors, hypothesis seeding and
LLM prompts all read from one source: the OWASP Smart Contract Top 10,
summaries of security relevant EIPs, an exploit pattern library and
per protocol type attack patterns.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

OWASP_SC_TOP10: list[dict[str, Any]] = [
    {"id": "SC01", "title": "Access Control Vulnerabilities",
     "description": "Missing or incorrect permission checks let unprivileged "
                    "callers invoke privileged functions such as mint, "
                    "pause, upgrade or treasury withdrawal.",
     "detector_hints": ["public/external functions without modifiers",
                        "onlyOwner present but owner is unset or zero",
                        "role checks against tx.origin"]},
    {"id": "SC02", "title": "Price Oracle Manipulation",
     "description": "Prices taken from manipulable sources (spot AMM "
                    "reserves, stale feeds) let attackers borrow or redeem "
                    "against a false valuation.",
     "detector_hints": ["getReserves used as a price",
                        "Chainlink latestRoundData without staleness check",
                        "no TWAP or deviation bound"]},
    {"id": "SC03", "title": "Logic Errors",
     "description": "Flawed business logic: wrong accounting order, "
                    "incorrect state transitions or broken invariants that "
                    "no single line looks wrong in isolation.",
     "detector_hints": ["invariant tests missing for accounting",
                        "state updated after external calls",
                        "edge cases at zero supply or first deposit"]},
    {"id": "SC04", "title": "Lack of Input Validation",
     "description": "Unvalidated addresses, amounts, array lengths or "
                    "signatures let callers push the contract into states "
                    "the designer never considered.",
     "detector_hints": ["zero address accepted for critical setters",
                        "array length mismatch not checked",
                        "amount zero or max not handled"]},
    {"id": "SC05", "title": "Reentrancy Attacks",
     "description": "External calls made before state is finalised let a "
                    "malicious receiver re-enter and repeat withdrawals or "
                    "observe inconsistent state (read only reentrancy).",
     "detector_hints": ["call before balance decrement",
                        "no ReentrancyGuard on value paths",
                        "ERC721/ERC1155 receiver hooks"]},
    {"id": "SC06", "title": "Unchecked External Calls",
     "description": "Return values of call, send and token transfers are "
                    "ignored, so failures silently corrupt accounting.",
     "detector_hints": ["bare .call without success check",
                        "transfer return value discarded",
                        "SafeERC20 not used for odd tokens"]},
    {"id": "SC07", "title": "Flash Loan Attacks",
     "description": "Uncollateralised same transaction capital amplifies "
                    "oracle, governance and accounting flaws that would "
                    "otherwise need real funds.",
     "detector_hints": ["governance voting power read in same block",
                        "spot price used for collateral",
                        "rewards claimable with borrowed balance"]},
    {"id": "SC08", "title": "Integer Overflow and Underflow",
     "description": "Arithmetic wraps or truncates: unchecked blocks, "
                    "downcasts and division before multiplication distort "
                    "balances and shares.",
     "detector_hints": ["unchecked blocks around user amounts",
                        "uint256 downcast without bounds check",
                        "division before multiplication"]},
    {"id": "SC09", "title": "Insecure Randomness",
     "description": "Blockhash, timestamp or prevrandao used as entropy "
                    "is predictable or influenceable by validators and "
                    "callers who can retry until they win.",
     "detector_hints": ["block.timestamp in outcome logic",
                        "blockhash of recent blocks",
                        "winner chosen in same transaction as entry"]},
    {"id": "SC10", "title": "Denial of Service",
     "description": "Unbounded loops, reverting receivers or gas griefing "
                    "permanently block withdrawals, liquidations or "
                    "settlement for everyone.",
     "detector_hints": ["loop over user controlled array",
                        "push payments to arbitrary receivers",
                        "single reverting payee blocks batch"]},
]

EIP_SUMMARIES: dict[str, dict[str, Any]] = {
    "EIP-1967": {
        "eip": 1967, "title": "Proxy Storage Slots",
        "summary": "Standard storage slots for proxy implementation, admin "
                   "and beacon addresses, chosen to avoid collisions with "
                   "implementation storage.",
        "security_notes": [
            "Read the implementation slot to identify the real logic contract",
            "An admin slot pointing at an EOA is a single key takeover risk",
            "Uninitialised implementation contracts can be claimed directly",
        ],
        "detector_hints": ["slot 0x360894... implementation",
                           "slot 0xb53127... admin"]},
    "EIP-1822": {
        "eip": 1822, "title": "Universal Upgradeable Proxy Standard (UUPS)",
        "summary": "Upgrade logic lives in the implementation contract "
                   "itself; the proxy is a thin delegatecall forwarder.",
        "security_notes": [
            "upgradeTo must be access controlled in every implementation",
            "A missing _authorizeUpgrade override bricks or opens upgrades",
            "New implementations must keep storage layout compatible",
        ],
        "detector_hints": ["proxiableUUID", "_authorizeUpgrade"]},
    "EIP-712": {
        "eip": 712, "title": "Typed Structured Data Hashing and Signing",
        "summary": "Domain separated hashing for off chain signatures: "
                   "domain includes name, version, chain id and verifying "
                   "contract.",
        "security_notes": [
            "Missing chain id or contract in the domain enables replay",
            "Struct hashing bugs let one signature authorise another action",
            "Nonces must be consumed exactly once per signer",
        ],
        "detector_hints": ["DOMAIN_SEPARATOR construction",
                           "hashStruct type strings"]},
    "EIP-2612": {
        "eip": 2612, "title": "Permit Extension for ERC-20",
        "summary": "Gasless approvals via EIP-712 signatures with a nonce "
                   "and deadline, consumed by the token contract.",
        "security_notes": [
            "Permit front running can grief flows that assume the permit "
            "lands first; wrap in try/catch",
            "Deadline and nonce must both be enforced",
            "Tokens without permit break integrations that call it blindly",
        ],
        "detector_hints": ["permit() nonce increment", "DOMAIN_SEPARATOR"]},
    "EIP-4626": {
        "eip": 4626, "title": "Tokenized Vault Standard",
        "summary": "Standard share based vault interface: deposit, mint, "
                   "withdraw and redeem against an underlying asset.",
        "security_notes": [
            "First depositor share inflation via donation is the classic "
            "attack; virtual shares or dead shares mitigate it",
            "Rounding must favour the vault, never the caller",
            "totalAssets must not be manipulable by direct transfers",
        ],
        "detector_hints": ["convertToShares rounding direction",
                           "empty vault exchange rate"]},
    "EIP-4337": {
        "eip": 4337, "title": "Account Abstraction Using Alt Mempool",
        "summary": "Smart accounts validate UserOperations through a "
                   "bundler and EntryPoint instead of plain transactions.",
        "security_notes": [
            "validateUserOp must check signature, nonce and prefund exactly",
            "Paymaster validation flaws drain sponsor deposits",
            "Simulation versus execution divergence enables bundler griefing",
        ],
        "detector_hints": ["validateUserOp return value packing",
                           "paymasterAndData parsing"]},
    "EIP-4361": {
        "eip": 4361, "title": "Sign-In with Ethereum (SIWE)",
        "summary": "Standard message format for wallet based login: domain, "
                   "address, statement, uri, version, chain id, nonce, "
                   "issued at and expiration.",
        "security_notes": [
            "Server must verify domain, nonce freshness and expiration, "
            "not just the signature",
            "A nonce that never rotates makes captured messages replayable",
            "Chain id mismatch between message and session enables cross "
            "chain confusion",
        ],
        "detector_hints": ["nonce store single use", "domain binding"]},
    "EIP-1271": {
        "eip": 1271, "title": "Standard Signature Validation for Contracts",
        "summary": "Contracts answer isValidSignature(hash, signature) "
                   "returning the magic value 0x1626ba7e when valid.",
        "security_notes": [
            "Callers must check the magic return value, not just success",
            "A wallet that validates any hash is a universal signer",
            "Replay protection is the caller's job: bind nonce and domain",
        ],
        "detector_hints": ["isValidSignature magic value check",
                           "try/catch around validation"]},
}

EXPLOIT_PATTERNS: list[dict[str, Any]] = [
    {"id": "reentrancy", "name": "Reentrancy", "vuln_class": "reentrancy",
     "root_cause": "State is updated after an external call, so the "
                   "receiver can re-enter while balances are stale.",
     "checks": ["Trace every external call on value paths",
                "Confirm checks-effects-interactions ordering",
                "Test ERC721/1155 receiver hooks and read only reentrancy"],
     "severity_hint": "critical"},
    {"id": "oracle-manipulation", "name": "Oracle Manipulation",
     "vuln_class": "oracle-manipulation",
     "root_cause": "A manipulable or stale price source values collateral, "
                   "settlement or liquidation.",
     "checks": ["Identify every price source and its update cadence",
                "Check staleness, deviation and sequencer uptime guards",
                "Model flash loan cost to move the price"],
     "severity_hint": "critical"},
    {"id": "flash-loan", "name": "Flash Loan Amplification",
     "vuln_class": "flash-loan",
     "root_cause": "Same transaction borrowed capital satisfies balance, "
                   "voting or liquidity checks meant to require real stake.",
     "checks": ["Find balance based checks readable mid transaction",
                "Check governance snapshot timing",
                "Combine with oracle and reward claim paths"],
     "severity_hint": "high"},
    {"id": "bridge-validator", "name": "Bridge Validator Compromise",
     "vuln_class": "bridge-validator",
     "root_cause": "Minting on the destination chain trusts a small "
                   "validator set, a single relayer key or unverified "
                   "message proofs.",
     "checks": ["Count validators and threshold",
                "Verify signature domain separation and replay nonces",
                "Reconcile locked versus minted supply"],
     "severity_hint": "critical"},
    {"id": "upgrade-takeover", "name": "Upgrade Takeover",
     "vuln_class": "upgrade-takeover",
     "root_cause": "Proxy admin or UUPS upgrade function is unprotected, "
                   "or the implementation is uninitialised and claimable.",
     "checks": ["Read EIP-1967 admin and implementation slots",
                "Call initialize on the implementation in a fork",
                "Check timelock and multisig on upgrade authority"],
     "severity_hint": "critical"},
    {"id": "bola", "name": "Broken Object Level Authorization (BOLA/IDOR)",
     "vuln_class": "bola",
     "root_cause": "An API returns or mutates objects by id without "
                   "checking the caller owns the object.",
     "checks": ["Create two accounts and swap object ids",
                "Test list, detail, update and delete verbs",
                "Check nested resources and export endpoints"],
     "severity_hint": "high"},
    {"id": "jwt-confusion", "name": "JWT Algorithm Confusion",
     "vuln_class": "jwt-confusion",
     "root_cause": "The verifier accepts alg none, or verifies an HS256 "
                   "token with the RSA public key as the HMAC secret, or "
                   "trusts a kid header pointing at attacker material.",
     "checks": ["Try alg none and empty signature",
                "Try HS256 signed with the public key",
                "Probe kid path traversal and jku/x5u injection"],
     "severity_hint": "critical"},
    {"id": "siwe-replay", "name": "SIWE Replay",
     "vuln_class": "siwe-replay",
     "root_cause": "Sign-In with Ethereum messages are accepted without "
                   "single use nonce, domain binding or expiration checks.",
     "checks": ["Replay a captured login message verbatim",
                "Swap domain and chain id in the message",
                "Check nonce rotation after successful login"],
     "severity_hint": "high"},
    {"id": "signature-replay", "name": "Signature Replay and Malleability",
     "vuln_class": "signature-replay",
     "root_cause": "Signed payloads lack nonce, deadline, chain id or "
                   "contract binding, or accept malleable s values.",
     "checks": ["Replay across chains, contracts and functions",
                "Flip s to its malleable counterpart",
                "Check ecrecover zero address handling"],
     "severity_hint": "high"},
    {"id": "access-control", "name": "Broken Access Control",
     "vuln_class": "access-control",
     "root_cause": "Privileged functions miss modifiers, or roles can be "
                   "granted by unprivileged callers.",
     "checks": ["Enumerate write functions and their guards",
                "Call each privileged function from a fresh account",
                "Check initializer and role admin wiring"],
     "severity_hint": "critical"},
    {"id": "vault-inflation", "name": "Vault Share Inflation",
     "vuln_class": "vault-inflation",
     "root_cause": "First depositor donates assets to inflate the share "
                   "price so later deposits mint zero shares.",
     "checks": ["Deposit 1 wei, donate, watch next depositor shares",
                "Check virtual shares offset in EIP-4626 vaults",
                "Verify rounding favours the vault"],
     "severity_hint": "high"},
    {"id": "front-running", "name": "Front Running and MEV",
     "vuln_class": "front-running",
     "root_cause": "Profitable ordering is visible in the mempool and "
                   "transactions lack slippage, deadline or commit reveal "
                   "protection.",
     "checks": ["Check min output and deadline parameters",
                "Look for sandwichable swaps and liquidations",
                "Test approval front running on allowance changes"],
     "severity_hint": "medium"},
    {"id": "unchecked-call", "name": "Unchecked External Call",
     "vuln_class": "unchecked-external-call",
     "root_cause": "Failed calls or token transfers are ignored, so "
                   "accounting credits value that never moved.",
     "checks": ["Search bare call, send and transfer usage",
                "Test with fee on transfer and reverting tokens",
                "Confirm SafeERC20 or explicit success checks"],
     "severity_hint": "high"},
    {"id": "governance-takeover", "name": "Governance Takeover",
     "vuln_class": "governance-takeover",
     "root_cause": "Voting power can be borrowed, flash loaned or "
                   "double counted, letting one actor pass and execute "
                   "treasury proposals.",
     "checks": ["Check snapshot block versus proposal creation",
                "Trace delegation and checkpoint accounting",
                "Verify timelock delay before execution"],
     "severity_hint": "critical"},
]

PROTOCOL_PATTERNS: dict[str, dict[str, Any]] = {
    "lending": {
        "description": "Collateralised borrowing markets with liquidation.",
        "assets": ["collateral", "borrowed funds", "liquidation bonuses"],
        "invariants": ["solvency: collateral value covers debt",
                       "liquidations only below health factor 1"],
        "hypotheses": [
            {"title": "Oracle manipulation to borrow against inflated "
                      "collateral", "vuln_class": "oracle-manipulation",
             "rationale": "Borrow limits derive from a price feed.",
             "checks": ["Price source and staleness guards",
                        "Flash loan cost versus borrowable amount"]},
            {"title": "Liquidation accounting error", 
             "vuln_class": "logic-error",
             "rationale": "Seize and repay math runs under stress.",
             "checks": ["Trace seize/repay math",
                        "Bad debt and dust position handling"]},
            {"title": "Interest index rounding exploitation",
             "vuln_class": "logic-error",
             "rationale": "Index math compounds across users.",
             "checks": ["Accrual index updates",
                        "First depositor edge cases"]},
        ],
    },
    "bridge": {
        "description": "Cross chain message and asset transfer.",
        "assets": ["locked funds", "minted wrapped supply"],
        "invariants": ["minted supply never exceeds locked supply",
                       "each message executes at most once"],
        "hypotheses": [
            {"title": "Validator signature bypass or threshold flaw",
             "vuln_class": "bridge-validator",
             "rationale": "Locked value concentrates behind verification.",
             "checks": ["Validator count and threshold",
                        "Signature domain separation"]},
            {"title": "Cross chain message replay",
             "vuln_class": "signature-replay",
             "rationale": "Payloads may lack chain binding.",
             "checks": ["Nonce and chain id in signed payload",
                        "Replay on a fork of the other chain"]},
            {"title": "Locked and minted supply desync",
             "vuln_class": "logic-error",
             "rationale": "Accounting drift creates unbacked assets.",
             "checks": ["Reconcile lock and mint paths",
                        "Fee and partial fill handling"]},
        ],
    },
    "dex": {
        "description": "Automated market makers and order book exchanges.",
        "assets": ["pool reserves", "LP shares", "swap output"],
        "invariants": ["constant product never decreases after fees",
                       "reserves match actual token balances"],
        "hypotheses": [
            {"title": "Reserve manipulation via donation and sync",
             "vuln_class": "oracle-manipulation",
             "rationale": "Spot reserves double as a price.",
             "checks": ["Donation, skim and sync paths",
                        "Fee on transfer token handling"]},
            {"title": "Slippage and deadline misuse",
             "vuln_class": "front-running",
             "rationale": "Missing bounds enable sandwich extraction.",
             "checks": ["Min output enforcement",
                        "Deadline parameter required"]},
            {"title": "Unchecked token transfer results",
             "vuln_class": "unchecked-external-call",
             "rationale": "Odd tokens break naive accounting.",
             "checks": ["Raw transfer usage",
                        "Rebasing token behaviour"]},
        ],
    },
    "staking": {
        "description": "Reward bearing deposits with lockups.",
        "assets": ["staked principal", "reward emissions"],
        "invariants": ["rewards proportional to stake and time",
                       "principal withdrawable after unbonding"],
        "hypotheses": [
            {"title": "Reward timing gaming",
             "vuln_class": "logic-error",
             "rationale": "Reward indices are ordering sensitive.",
             "checks": ["Reward per token updates on entry and exit",
                        "Deposit before distribution, exit after"]},
            {"title": "Unbonding bypass",
             "vuln_class": "access-control",
             "rationale": "Lock state machines often have a shortcut path.",
             "checks": ["Trace unbonding transitions",
                        "Emergency withdraw guards"]},
        ],
    },
    "nft": {
        "description": "Non fungible minting, marketplaces and royalties.",
        "assets": ["mint supply", "sale proceeds", "royalties"],
        "invariants": ["supply never exceeds cap",
                       "settlement splits sum to sale price"],
        "hypotheses": [
            {"title": "Mint authorisation or supply cap bypass",
             "vuln_class": "access-control",
             "rationale": "Mint paths are frequently under guarded.",
             "checks": ["Mint modifiers and cap enforcement",
                        "Allowlist proof reuse"]},
            {"title": "Marketplace settlement or royalty bypass",
             "vuln_class": "logic-error",
             "rationale": "Settlement splits value between parties.",
             "checks": ["Trace sale settlement splits",
                        "Signature based order replay"]},
        ],
    },
}


def _entry_text(entry: dict[str, Any]) -> str:
    parts: list[str] = []
    for value in entry.values():
        if isinstance(value, dict):
            parts.append(_entry_text(value))
        elif isinstance(value, (list, tuple)):
            parts.extend(str(v) for v in value)
        else:
            parts.append(str(value))
    return " ".join(parts)


def _all_entries() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for item in OWASP_SC_TOP10:
        entries.append({"kind": "owasp", "id": item["id"],
                        "title": item["title"], "data": item})
    for key, item in EIP_SUMMARIES.items():
        entries.append({"kind": "eip", "id": key,
                        "title": f"{key} {item['title']}", "data": item})
    for item in EXPLOIT_PATTERNS:
        entries.append({"kind": "exploit_pattern", "id": item["id"],
                        "title": item["name"], "data": item})
    for name, item in PROTOCOL_PATTERNS.items():
        entries.append({"kind": "protocol", "id": name,
                        "title": f"{name} protocol pattern", "data": item})
    return entries


def search_knowledge(query: str, k: int = 10) -> list[dict[str, Any]]:
    """Keyword ranking over every knowledge pack.

    Title matches weigh three times body matches. Returns ranked dicts
    with kind, id, title, score and the underlying data entry.
    """
    tokens = [t for t in re.findall(r"[a-z0-9]+", str(query).lower())
              if len(t) > 1]
    if not tokens:
        return []
    results = []
    for entry in _all_entries():
        title_text = entry["title"].lower()
        body_text = _entry_text(entry["data"]).lower()
        score = 0.0
        for token in tokens:
            if token in title_text:
                score += 3.0
            score += min(body_text.count(token), 5) * 1.0
        if score > 0:
            results.append({
                "kind": entry["kind"], "id": entry["id"],
                "title": entry["title"], "score": round(score, 2),
                "data": entry["data"],
            })
    results.sort(key=lambda r: (-r["score"], r["title"]))
    return results[: max(int(k), 0)]


def _render_owasp() -> str:
    lines = ["## OWASP Smart Contract Top 10"]
    for item in OWASP_SC_TOP10:
        lines.append(f"- {item['id']} {item['title']}: {item['description']}")
        lines.append("  Detector hints: " + "; ".join(item["detector_hints"]))
    return "\n".join(lines)


def _render_eip(key: str) -> str:
    item = EIP_SUMMARIES[key]
    lines = [f"## {key}: {item['title']}", item["summary"],
             "Security notes:"]
    lines.extend(f"- {note}" for note in item["security_notes"])
    lines.append("Detector hints: " + "; ".join(item["detector_hints"]))
    return "\n".join(lines)


def _render_pattern(item: dict[str, Any]) -> str:
    lines = [f"## Exploit pattern: {item['name']} ({item['vuln_class']})",
             f"Root cause: {item['root_cause']}", "Checks:"]
    lines.extend(f"- {check}" for check in item["checks"])
    return "\n".join(lines)


def _render_protocol(name: str) -> str:
    item = PROTOCOL_PATTERNS[name]
    lines = [f"## Protocol pattern: {name}", item["description"],
             "Invariants: " + "; ".join(item["invariants"]), "Hypotheses:"]
    for hyp in item["hypotheses"]:
        lines.append(f"- {hyp['title']} ({hyp['vuln_class']}): "
                     f"{hyp['rationale']}")
        lines.extend(f"  - check: {c}" for c in hyp["checks"])
    return "\n".join(lines)


def knowledge_pack_text(topics: str | Iterable[str] | None = None) -> str:
    """Render selected knowledge packs as prompt ready text.

    ``topics`` may name packs ("owasp", "eips", "patterns", "protocols"),
    specific entries ("EIP-712", "712", "reentrancy", "lending") or free
    keywords, which fall back to keyword search. With no topics, a compact
    pack covering the OWASP list and every exploit pattern is returned.
    """
    if topics is None:
        wanted: list[str] = []
    elif isinstance(topics, str):
        wanted = [topics]
    else:
        wanted = [str(t) for t in topics]
    if not wanted:
        sections = [_render_owasp()]
        sections.extend(_render_pattern(p) for p in EXPLOIT_PATTERNS)
        return "\n\n".join(sections)

    sections: list[str] = []
    seen: set[str] = set()

    def add(key: str, text: str) -> None:
        if key not in seen:
            seen.add(key)
            sections.append(text)

    for topic in wanted:
        key = topic.strip().lower()
        if key in ("owasp", "owasp-sc-top10", "top10", "top-10"):
            add("owasp", _render_owasp())
        elif key in ("eip", "eips"):
            for eip_key in EIP_SUMMARIES:
                add(eip_key, _render_eip(eip_key))
        elif key in ("pattern", "patterns", "exploit", "exploits",
                     "exploit-patterns"):
            for pattern in EXPLOIT_PATTERNS:
                add(pattern["id"], _render_pattern(pattern))
        elif key in ("protocol", "protocols"):
            for name in PROTOCOL_PATTERNS:
                add(name, _render_protocol(name))
        elif key.upper() in EIP_SUMMARIES:
            add(key.upper(), _render_eip(key.upper()))
        elif key.isdigit() and f"EIP-{key}" in EIP_SUMMARIES:
            add(f"EIP-{key}", _render_eip(f"EIP-{key}"))
        elif key in PROTOCOL_PATTERNS:
            add(key, _render_protocol(key))
        else:
            pattern = next(
                (p for p in EXPLOIT_PATTERNS
                 if key in (p["id"], p["vuln_class"], p["name"].lower())),
                None,
            )
            if pattern is not None:
                add(pattern["id"], _render_pattern(pattern))
                continue
            for hit in search_knowledge(topic, k=3):
                data = hit["data"]
                if hit["kind"] == "owasp":
                    add("owasp", _render_owasp())
                elif hit["kind"] == "eip":
                    add(hit["id"], _render_eip(hit["id"]))
                elif hit["kind"] == "protocol":
                    add(hit["id"], _render_protocol(hit["id"]))
                else:
                    add(hit["id"], _render_pattern(data))
    return "\n\n".join(sections)
