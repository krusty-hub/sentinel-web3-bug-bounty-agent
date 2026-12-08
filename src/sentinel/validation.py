"""Validator layer: severity mapping, impact quantification, gates.

A finding is only "validated" with a passing PoC, sufficient
confidence, and no duplicate. Critical findings always route to
human review before submission, even when the PoC passes. Web2
replay only runs when the caller asserts authorization and the
target is inside the declared scope.
"""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import urlparse

from .models import Finding
from .tool_adapters import run_forge_test

CONFIDENCE_THRESHOLD = 0.70

# Minimum quantified impact (USD) for each severity per platform.
# Critical additionally requires the impact to be a material share
# of TVL where TVL is known. These are SENTINEL defaults for triage,
# not a claim about any platform's current published table.
SEVERITY_TABLES: dict[str, dict[str, float]] = {
    "immunefi": {"critical": 100_000, "high": 10_000, "medium": 1_000,
                 "low": 0},
    "hackenproof": {"critical": 50_000, "high": 5_000, "medium": 500,
                    "low": 0},
    "hackerone": {"critical": 50_000, "high": 5_000, "medium": 500,
                  "low": 0},
    "sherlock": {"critical": 100_000, "high": 10_000, "medium": 1_000,
                 "low": 0},
}
PLATFORMS = tuple(SEVERITY_TABLES)
_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")
_CRITICAL_TVL_SHARE = 0.05


def map_severity(finding: Finding, platform: str = "immunefi",
                 tvl_usd: float | None = None,
                 impact_usd: float | None = None) -> dict[str, Any]:
    """Map a finding severity onto a platform table with downgrades.

    Critical requires quantified impact at or above the platform
    threshold, and at least 5 percent of TVL when TVL is known.
    Lower severities downgrade stepwise when quantified impact falls
    below their threshold. Unknown impact keeps the severity but is
    flagged as unverified.
    """
    platform = platform.lower()
    if platform not in SEVERITY_TABLES:
        raise ValueError(
            f"unknown platform {platform!r}; choose from {PLATFORMS}")
    table = SEVERITY_TABLES[platform]
    original = finding.severity
    mapped = original
    reasons: list[str] = []
    if impact_usd is None:
        reasons.append("impact not quantified; severity kept but "
                       "unverified against platform thresholds")
        return {"platform": platform, "original": original,
                "mapped": mapped, "reasons": reasons,
                "thresholds": dict(table), "impact_usd": None,
                "tvl_usd": tvl_usd}
    impact = max(0.0, float(impact_usd))
    while mapped in table and impact < table[mapped]:
        lower = _SEVERITY_ORDER[_SEVERITY_ORDER.index(mapped) - 1]
        reasons.append(
            f"{mapped} requires impact >= ${table[mapped]:,.0f} on "
            f"{platform}; quantified impact is ${impact:,.0f}, "
            f"downgraded to {lower}")
        mapped = lower
        if mapped == "informational":
            break
    if mapped == "critical" and tvl_usd:
        share = impact / float(tvl_usd)
        if share < _CRITICAL_TVL_SHARE:
            reasons.append(
                f"critical impact is {share:.1%} of TVL, below the "
                f"{_CRITICAL_TVL_SHARE:.0%} materiality share; "
                "downgraded to high")
            mapped = "high"
    if not reasons:
        reasons.append(
            f"quantified impact ${impact:,.0f} meets the {platform} "
            f"{mapped} threshold")
    return {"platform": platform, "original": original, "mapped": mapped,
            "reasons": reasons, "thresholds": dict(table),
            "impact_usd": impact, "tvl_usd": tvl_usd}


_PRECONDITION_FACTORS = {
    "none": 1.0,
    "unprivileged": 1.0,
    "flash_loan": 0.9,
    "market_conditions": 0.6,
    "victim_interaction": 0.5,
    "timing": 0.5,
    "privileged": 0.1,
    "governance": 0.05,
    "admin_key_compromise": 0.05,
}


def quantify_impact(finding: Finding, tvl_usd: float = 0.0,
                    extractable_usd: float | None = None,
                    precondition: str = "none") -> dict[str, Any]:
    """Quantify extractable and expected loss for a finding."""
    tvl = max(0.0, float(tvl_usd or 0.0))
    if extractable_usd is None:
        # No measured extraction: bound by severity share of TVL and
        # say so, rather than inventing a precise figure.
        share = {"critical": 1.0, "high": 0.25, "medium": 0.05,
                 "low": 0.01, "informational": 0.0}[finding.severity]
        extractable = tvl * share
        basis = f"estimated as {share:.0%} of TVL for {finding.severity} " \
                "severity; no measured extraction supplied"
    else:
        extractable = max(0.0, float(extractable_usd))
        basis = "measured extractable amount supplied by caller"
    capped = min(extractable, tvl) if tvl else extractable
    factor = _PRECONDITION_FACTORS.get(
        precondition.strip().lower().replace(" ", "_").replace("-", "_"),
        0.5)
    expected = capped * factor
    ratio = capped / tvl if tvl else None
    if capped >= 100_000 and (ratio is None or ratio >= 0.05):
        hint = "critical"
    elif capped >= 10_000:
        hint = "high"
    elif capped >= 1_000:
        hint = "medium"
    elif capped > 0:
        hint = "low"
    else:
        hint = "informational"
    return {
        "finding": finding.title,
        "severity": finding.severity,
        "tvl_usd": tvl,
        "extractable_usd": round(capped, 2),
        "extractable_capped_at_tvl": bool(tvl and extractable > tvl),
        "tvl_share": round(ratio, 6) if ratio is not None else None,
        "precondition": precondition,
        "precondition_factor": factor,
        "expected_loss_usd": round(expected, 2),
        "severity_hint": hint,
        "basis": basis,
    }


def blast_radius(finding: Finding, tvl_usd: float = 0.0,
                 extractable_usd: float | None = None,
                 affected_users: int | None = None) -> dict[str, Any]:
    """Estimate how widely a finding's impact spreads."""
    impact = quantify_impact(finding, tvl_usd, extractable_usd)
    share = impact["tvl_share"]
    if share is not None and share >= 0.5:
        level = "protocol-wide"
    elif share is not None and share >= 0.1:
        level = "major"
    elif impact["extractable_usd"] >= 10_000:
        level = "contained"
    elif impact["extractable_usd"] > 0:
        level = "limited"
    else:
        level = "negligible"
    return {
        "finding": finding.title,
        "component": finding.component,
        "level": level,
        "tvl_usd": impact["tvl_usd"],
        "extractable_usd": impact["extractable_usd"],
        "tvl_share": share,
        "affected_users": affected_users,
        "summary": f"{level} blast radius: up to "
                   f"${impact['extractable_usd']:,.0f} extractable"
                   + (f" ({share:.1%} of TVL)" if share is not None
                      else "")
                   + (f", {affected_users} users affected"
                      if affected_users is not None else ""),
    }


estimate_blast_radius = blast_radius


def _poc_passed(poc_result: dict[str, Any] | None) -> bool | None:
    """True/False when a PoC ran, None when there is no PoC evidence."""
    if not poc_result:
        return None
    if poc_result.get("status") in ("unavailable", "error", "blocked"):
        return None
    if "passed" in poc_result:
        return bool(poc_result["passed"])
    results = poc_result.get("results") or []
    if results and all(isinstance(r, dict) and "passed" in r
                       for r in results):
        return all(bool(r["passed"]) for r in results)
    if poc_result.get("status") == "ok":
        return True
    return None


class ValidationGate:
    """Decide validated / parked / discarded / human_review."""

    def __init__(self, confidence_threshold: float = CONFIDENCE_THRESHOLD
                 ) -> None:
        self.confidence_threshold = confidence_threshold

    def validate_finding(self, finding: Finding,
                         poc_result: dict[str, Any] | None = None,
                         duplicate: bool = False) -> dict[str, Any]:
        reasons: list[str] = []
        flags: list[str] = []
        if duplicate:
            return {"decision": "discarded", "validated": False,
                    "human_review_required": False, "flags": ["duplicate"],
                    "reasons": ["duplicate of an existing finding"]}
        passed = _poc_passed(poc_result)
        if passed is None:
            detail = ""
            if poc_result:
                detail = f" ({poc_result.get('status')}: " \
                         f"{poc_result.get('detail', '')})".strip()
            reasons.append("no passing PoC evidence" + detail)
            return {"decision": "parked", "validated": False,
                    "human_review_required": False, "flags": ["no_poc"],
                    "reasons": reasons}
        if not passed:
            reasons.append("PoC ran but did not pass; the finding is not "
                           "reproduced as stated")
            return {"decision": "parked", "validated": False,
                    "human_review_required": False,
                    "flags": ["poc_failed"], "reasons": reasons}
        reasons.append("PoC passed")
        if finding.confidence < self.confidence_threshold:
            flags.append("low_confidence")
            reasons.append(
                f"confidence {finding.confidence:.2f} below threshold "
                f"{self.confidence_threshold:.2f}")
            return {"decision": "human_review", "validated": False,
                    "human_review_required": True, "flags": flags,
                    "reasons": reasons}
        if finding.severity == "critical":
            flags.append("critical_human_review")
            reasons.append("critical severity requires human review "
                           "before submission, even with a passing PoC")
            return {"decision": "human_review", "validated": True,
                    "human_review_required": True, "flags": flags,
                    "reasons": reasons}
        reasons.append("confidence above threshold and not a duplicate")
        return {"decision": "validated", "validated": True,
                "human_review_required": False, "flags": flags,
                "reasons": reasons}


def validate_with_foundry(
    finding: Finding, project_dir: str, test_name: str,
    duplicate: bool = False, timeout: float = 600.0,
    runner: Callable[..., dict[str, Any]] = run_forge_test,
    gate: ValidationGate | None = None,
) -> dict[str, Any]:
    """Validate a finding by running its Foundry PoC when forge exists.

    When forge is unavailable the finding is parked with the honest
    reason from the adapter, never marked validated.
    """
    poc_result = runner(project_dir, test_name, timeout=timeout)
    decision = (gate or ValidationGate()).validate_finding(
        finding, poc_result, duplicate=duplicate)
    return {**decision, "poc_result": poc_result}


# ---------------------------------------------------------------------------
# Web2 replay
# ---------------------------------------------------------------------------

_SENSITIVE_HEADERS = {"cookie", "authorization", "x-api-key",
                      "proxy-authorization"}


def _in_scope(scope: Any, url: str) -> bool:
    if scope is None:
        return True
    checker = getattr(scope, "is_domain_in_scope", None)
    if callable(checker):
        return bool(checker(url))
    host = (urlparse(url).hostname or "").lower()
    if isinstance(scope, (list, tuple, set)):
        return any(host == str(d).lower().lstrip("*.") or
                   host.endswith("." + str(d).lower().lstrip("*."))
                   for d in scope)
    if isinstance(scope, str):
        return host == scope.lower() or host.endswith("." + scope.lower())
    return False


def replay_web2(client: Any, request_spec: dict[str, Any],
                clean_session_headers: dict[str, str] | None = None,
                scope: Any = None,
                authorized: bool = False) -> dict[str, Any]:
    """Replay a captured HTTP request with a clean session.

    client is a callable taking the request spec dict and returning
    {"status": int, "body": str, "headers": dict}, or an object with
    a request(spec) method of the same shape. Captured Cookie and
    Authorization headers are stripped and replaced by
    clean_session_headers, so reproduction proves the issue does not
    depend on the original session. Nothing is sent unless
    authorized is True and the URL is in scope.
    """
    url = str(request_spec.get("url", ""))
    if not authorized:
        return {"status": "blocked", "reproduced": False,
                "marker_found": False, "status_code": None,
                "detail": "replay requires explicit authorization; "
                          "nothing was sent"}
    if not url or not _in_scope(scope, url):
        return {"status": "blocked", "reproduced": False,
                "marker_found": False, "status_code": None,
                "detail": f"target {url!r} is outside the declared "
                          "scope; nothing was sent"}
    headers = {
        k: v for k, v in (request_spec.get("headers") or {}).items()
        if k.lower() not in _SENSITIVE_HEADERS
    }
    headers.update(clean_session_headers or {})
    spec = {
        "method": str(request_spec.get("method", "GET")).upper(),
        "url": url,
        "headers": headers,
        "body": request_spec.get("body"),
    }
    try:
        if callable(client):
            response = client(spec)
        elif hasattr(client, "request"):
            response = client.request(spec)
        else:
            return {"status": "error", "reproduced": False,
                    "marker_found": False, "status_code": None,
                    "detail": "client is neither callable nor has a "
                              "request(spec) method"}
    except Exception as exc:  # client boundary: report, do not raise
        return {"status": "error", "reproduced": False,
                "marker_found": False, "status_code": None,
                "detail": f"replay request failed: {exc}"}
    if not isinstance(response, dict):
        return {"status": "error", "reproduced": False,
                "marker_found": False, "status_code": None,
                "detail": "client returned a non-dict response"}
    body = str(response.get("body") or response.get("text") or "")
    status_code = response.get("status") or response.get("status_code")
    marker = request_spec.get("expected_marker") or \
        request_spec.get("marker") or ""
    marker_found = bool(marker) and str(marker) in body
    expected_status = request_spec.get("expected_status")
    status_ok = expected_status is None or status_code == expected_status
    reproduced = bool(marker_found and status_ok) if marker else bool(
        status_ok and expected_status is not None)
    return {
        "status": "replayed",
        "reproduced": reproduced,
        "marker_found": marker_found,
        "expected_marker": marker,
        "status_code": status_code,
        "expected_status": expected_status,
        "detail": "expected marker present in clean-session response"
                  if marker_found else
                  "expected marker not present in clean-session response",
    }
