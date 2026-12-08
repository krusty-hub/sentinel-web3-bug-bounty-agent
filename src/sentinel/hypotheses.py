"""Attack hypothesis seeding ranked by protocol type."""

from __future__ import annotations

from .models import Hypothesis

# (title, severity 0-10, likelihood 0-1, rationale, checks)
_CATALOG: dict[str, list[tuple[str, float, float, str, list[str]]]] = {
    "lending": [
        ("Oracle price manipulation via flash loan", 10, 0.5,
         "Lending solvency depends on collateral pricing.",
         ["Identify price sources", "Check TWAP/Chainlink staleness guards"]),
        ("Liquidation accounting error", 9, 0.4,
         "Liquidation paths move user funds under stress.",
         ["Trace seize/repay math", "Check bad-debt handling"]),
        ("Interest accrual rounding exploitation", 7, 0.4,
         "Index math errors compound across users.",
         ["Review accrual index updates", "Check first-depositor edge cases"]),
        ("Unprotected initializer on proxy", 10, 0.3,
         "Upgradeable lending markets are common targets.",
         ["Check initialize guards", "Check implementation lock"]),
    ],
    "bridge": [
        ("Relayer/validator signature bypass", 10, 0.4,
         "Bridges concentrate locked value behind message verification.",
         ["Review signature domain separation", "Check replay protection"]),
        ("Message replay across chains", 10, 0.35,
         "Missing chain-id binding enables cross-chain replay.",
         ["Check nonce and chain binding in signed payloads"]),
        ("Locked/minted supply desync", 9, 0.35,
         "Accounting drift creates unbacked wrapped assets.",
         ["Reconcile lock and mint accounting paths"]),
    ],
    "dex": [
        ("Slippage/deadline parameter misuse", 8, 0.5,
         "Missing bounds enable sandwich extraction.",
         ["Check min-out and deadline enforcement"]),
        ("Pool reserve accounting manipulation", 9, 0.4,
         "Donation and sync/skim paths distort pricing.",
         ["Trace reserve updates", "Check fee-on-transfer handling"]),
        ("Unchecked ERC-20 transfer results", 6, 0.5,
         "Non-standard tokens break naive accounting.",
         ["Search raw transfer/transferFrom usage"]),
    ],
    "staking": [
        ("Reward calculation gaming by deposit/withdraw timing", 8, 0.5,
         "Reward indices are sensitive to ordering.",
         ["Check reward-per-token updates on entry/exit"]),
        ("Withdrawal queue or unbonding bypass", 8, 0.35,
         "Lock bypass breaks economic assumptions.",
         ["Trace unbonding state machine"]),
    ],
    "nft": [
        ("Mint authorization or supply cap bypass", 8, 0.45,
         "Mint paths are frequently under-guarded.",
         ["Check mint modifiers and cap enforcement"]),
        ("Royalty or marketplace settlement bypass", 6, 0.4,
         "Settlement logic splits value between parties.",
         ["Trace sale settlement splits"]),
    ],
    "generic": [
        ("Broken access control on privileged functions", 9, 0.5,
         "Missing modifiers are the most common critical class.",
         ["Enumerate write functions", "Verify guards on each"]),
        ("Unprotected initializer on proxy", 10, 0.3,
         "Upgradeable contracts must lock initialization.",
         ["Check initialize guards"]),
        ("Unchecked external call results", 7, 0.45,
         "Discarded failure signals corrupt accounting.",
         ["Search bare .call usage"]),
        ("Secret exposure in frontend bundle", 8, 0.4,
         "Shipped keys are a Web2/Web3 crossover risk.",
         ["Classify bundle keys public vs secret"]),
    ],
}


def seed_hypotheses(protocol_type: str) -> list[Hypothesis]:
    key = protocol_type.lower()
    entries = _CATALOG.get(key, _CATALOG["generic"])
    hyps = [
        Hypothesis(title, key if key in _CATALOG else "generic",
                   severity, likelihood, rationale, list(checks))
        for title, severity, likelihood, rationale, checks in entries
    ]
    return sorted(hyps, key=lambda h: h.score, reverse=True)
