"""Report completeness checks and platform submission adapters.

Safety model: adapters are dry run by default. A real submission needs
all three of dry_run=False, human_approved=True and platform credentials
in the environment. Anything else is refused before any network call.
Transports are injectable so tests never touch a real platform.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable

# Section headings each platform expects, with accepted synonyms.
_REQUIRED_SECTIONS: dict[str, dict[str, tuple[str, ...]]] = {
    "generic": {
        "summary": ("summary",),
        "detail": ("vulnerability detail", "vulnerability details",
                   "description", "root cause"),
        "impact": ("impact",),
        "poc": ("proof of concept", "poc", "steps to reproduce"),
        "fix": ("recommended fix", "remediation", "recommended mitigation",
                "fix"),
    },
    "immunefi": {
        "summary": ("summary",),
        "detail": ("vulnerability details", "vulnerability detail"),
        "impact": ("impact",),
        "poc": ("proof of concept",),
        "fix": ("recommended mitigation", "recommended fix"),
    },
    "hackenproof": {
        "summary": ("summary",),
        "detail": ("vulnerability description", "vulnerability details"),
        "impact": ("impact",),
        "poc": ("proof of concept", "poc"),
        "fix": ("recommended fix", "remediation"),
    },
    "hackerone": {
        "summary": ("summary",),
        "detail": ("vulnerability details", "vulnerability detail"),
        "impact": ("impact",),
        "poc": ("steps to reproduce", "proof of concept"),
        "fix": ("remediation", "recommended fix"),
    },
}

BOILERPLATE_PHRASES = (
    "as an ai",
    "it is important to note",
    "in conclusion",
    "furthermore, it should be noted",
    "this vulnerability could potentially lead to",
    "a malicious actor could potentially",
    "in today's rapidly evolving",
    "delve into",
    "it is worth noting",
    "please note that this is a theoretical",
    "could lead to significant losses",
    "severe consequences",
    "lorem ipsum",
    "todo",
    "tbd",
    "placeholder",
)

_IMPACT_TERMS = (
    "drain", "loss", "funds", "usd", "$", "steal", "stolen", "insolv",
    "takeover", "unauthorized", "bypass", "freeze", "frozen", "mint",
    "withdraw", "liquidat", "account takeover", "data exposure",
)

_EM_DASH = "\u2014"


def _as_dict(finding: Any) -> dict[str, Any]:
    if finding is None:
        return {}
    if isinstance(finding, dict):
        return dict(finding)
    to_dict = getattr(finding, "to_dict", None)
    if callable(to_dict):
        return dict(to_dict())
    raise TypeError("finding must be a dict or expose to_dict()")


def _sections(report_md: str) -> dict[str, str]:
    """Split markdown into heading (lowercase) -> body text."""
    sections: dict[str, str] = {}
    current: str | None = None
    buffer: list[str] = []
    for line in report_md.splitlines():
        match = re.match(r"^#{1,6}\s+(.*\S)\s*$", line)
        if match:
            if current is not None:
                sections[current] = "\n".join(buffer).strip()
            current = match.group(1).strip().lower()
            buffer = []
        elif current is not None:
            buffer.append(line)
    if current is not None:
        sections[current] = "\n".join(buffer).strip()
    return sections


def _issue(code: str, message: str, level: str = "error") -> dict[str, Any]:
    return {"code": code, "level": level, "message": message}


def triager_simulation(report_md: str, finding: Any,
                       platform: str = "generic") -> list[dict[str, Any]]:
    """Simulate a platform triager's completeness pass over a report.

    Returns a list of issues, each {code, level, message}. An empty list
    means the report looks submittable. Checks: required sections present
    and non empty, severity consistent with stated impact, proof of
    concept present in both finding and report, boilerplate phrases,
    em dashes, CWE and remediation recorded.
    """
    data = _as_dict(finding)
    report = str(report_md or "")
    platform_key = str(platform).lower()
    issues: list[dict[str, Any]] = []

    if platform_key not in _REQUIRED_SECTIONS:
        issues.append(_issue(
            "unknown_platform",
            f"unknown platform {platform!r}; expected one of "
            f"{sorted(_REQUIRED_SECTIONS)}"))
        platform_key = "generic"

    if not report.strip():
        issues.append(_issue("empty_report", "report markdown is empty"))
        return issues

    if not re.search(r"(?m)^#\s+\S", report):
        issues.append(_issue("missing_title",
                             "report has no top level title heading"))

    sections = _sections(report)
    bodies: dict[str, str] = {}
    for name, synonyms in _REQUIRED_SECTIONS[platform_key].items():
        body = None
        for heading, text in sections.items():
            if any(syn in heading for syn in synonyms):
                body = text
                break
        if body is None:
            issues.append(_issue(
                f"missing_section_{name}",
                f"missing required section: {name} "
                f"(expected heading like {synonyms[0]!r})"))
        elif len(body.strip()) < 20:
            issues.append(_issue(
                f"empty_section_{name}",
                f"section {name} is present but nearly empty"))
            bodies[name] = body
        else:
            bodies[name] = body

    severity = str(data.get("severity", "")).lower()
    impact_text = (bodies.get("impact", "") + " "
                   + str(data.get("impact", ""))).lower()
    has_impact_terms = any(term in impact_text for term in _IMPACT_TERMS)
    if severity in ("critical", "high"):
        if not impact_text.strip():
            issues.append(_issue(
                "severity_without_impact",
                f"severity is {severity} but no impact is stated"))
        elif not has_impact_terms:
            issues.append(_issue(
                "severity_impact_mismatch",
                f"severity is {severity} but the impact text does not "
                "describe concrete loss, takeover or fund movement"))
        elif not re.search(r"(\$|usd|eth|%|\d)", impact_text):
            issues.append(_issue(
                "impact_not_quantified",
                "impact is not quantified; state the exact loss or "
                "exposure in funds, percent or accounts",
                level="warning"))
    if severity in ("low", "informational") and any(
            term in impact_text
            for term in ("drain all", "all funds", "total loss",
                         "complete takeover")):
        issues.append(_issue(
            "severity_impact_mismatch",
            f"severity is {severity} but impact claims total loss; "
            "raise severity or correct the impact"))

    poc_steps = data.get("poc_steps") or []
    poc_evidence = str(data.get("poc_evidence", "")).strip()
    if not poc_steps and not poc_evidence:
        issues.append(_issue(
            "missing_poc",
            "finding carries no PoC steps or PoC evidence"))
    poc_body = bodies.get("poc", "")
    if poc_body:
        looks_runnable = bool(
            re.search(r"(?m)^\s*(\d+[.)]|[-*])\s+\S", poc_body)
            or "```" in poc_body
            or re.search(r"\b(forge|curl|cast|python|npx|npm|http)\b",
                         poc_body.lower())
        )
        if not looks_runnable:
            issues.append(_issue(
                "poc_not_reproducible",
                "PoC section has no numbered steps, code block or "
                "runnable command a triager can follow"))

    lowered = report.lower()
    for phrase in BOILERPLATE_PHRASES:
        if phrase in lowered:
            issues.append(_issue(
                "boilerplate",
                f"boilerplate phrase detected: {phrase!r}; replace with "
                "concrete, target specific detail",
                level="warning"))

    if _EM_DASH in report:
        issues.append(_issue(
            "em_dash",
            "report contains an em dash; use commas, periods or pipes"))

    cwe = str(data.get("cwe", "")).strip()
    if not cwe:
        issues.append(_issue("missing_cwe",
                             "finding has no CWE recorded",
                             level="warning"))
    elif cwe.lower() not in lowered:
        issues.append(_issue("cwe_not_in_report",
                             f"CWE {cwe} is not mentioned in the report",
                             level="warning"))

    if not str(data.get("remediation", "")).strip() \
            and "fix" not in bodies:
        issues.append(_issue("missing_remediation",
                             "no remediation recorded on the finding"))

    confidence = data.get("confidence")
    if isinstance(confidence, (int, float)) and confidence < 0.7:
        issues.append(_issue(
            "low_confidence",
            f"confidence {confidence:.2f} is below the 0.70 submission "
            "threshold",
            level="warning"))

    return issues


FIX_SUGGESTIONS: dict[str, dict[str, Any]] = {
    "reentrancy": {
        "summary": "Apply checks-effects-interactions and a reentrancy "
                   "guard on every value path.",
        "solidity": (
            "uint256 amount = balances[msg.sender];\n"
            "balances[msg.sender] = 0; // effects before interactions\n"
            "(bool ok, ) = msg.sender.call{value: amount}(\"\");\n"
            "require(ok, \"transfer failed\");"
        ),
        "checklist": ["Add nonReentrant to withdraw and claim paths",
                      "Audit read only reentrancy through view functions"],
    },
    "access-control": {
        "summary": "Gate privileged functions with explicit role checks "
                   "and test them from a fresh account.",
        "solidity": (
            "function setTreasury(address next) external onlyRole(ADMIN) {\n"
            "    require(next != address(0), \"zero address\");\n"
            "    treasury = next;\n"
            "}"
        ),
        "checklist": ["Enumerate write functions and their guards",
                      "Lock initializers with _disableInitializers()"],
    },
    "oracle-manipulation": {
        "summary": "Use a manipulation resistant price with staleness and "
                   "deviation checks; never spot AMM reserves.",
        "solidity": (
            "(, int256 price, , uint256 updatedAt, ) =\n"
            "    feed.latestRoundData();\n"
            "require(price > 0, \"bad price\");\n"
            "require(block.timestamp - updatedAt <= MAX_STALENESS,\n"
            "        \"stale price\");"
        ),
        "checklist": ["Add sequencer uptime check on L2",
                      "Bound deviation against a second source"],
    },
    "unchecked-external-call": {
        "summary": "Check every call and token transfer result; use "
                   "SafeERC20 for tokens.",
        "solidity": (
            "using SafeERC20 for IERC20;\n"
            "token.safeTransferFrom(msg.sender, address(this), amount);"
        ),
        "checklist": ["Search bare .call and discarded transfer returns",
                      "Test fee on transfer and reverting tokens"],
    },
    "signature-replay": {
        "summary": "Bind signatures to chain, contract, nonce and "
                   "deadline with EIP-712; consume nonces once.",
        "solidity": (
            "bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(\n"
            "    TYPEHASH, account, amount, nonces[account]++, deadline)));\n"
            "require(SignatureChecker.isValidSignatureNow(\n"
            "    account, digest, signature), \"bad signature\");"
        ),
        "checklist": ["Reject malleable s values",
                      "Handle ecrecover returning address(0)"],
    },
    "bridge-validator": {
        "summary": "Require a threshold of independent validators, domain "
                   "separated messages and single use nonces; reconcile "
                   "locked versus minted supply on chain.",
        "solidity": (
            "require(validSignatures >= threshold, \"below threshold\");\n"
            "require(!processed[messageHash], \"replay\");\n"
            "processed[messageHash] = true;"
        ),
        "checklist": ["Publish validator set and rotation procedure",
                      "Add mint caps and pause on supply desync"],
    },
    "upgrade-takeover": {
        "summary": "Put upgrade authority behind a timelocked multisig "
                   "and lock the implementation initializer.",
        "solidity": (
            "constructor() { _disableInitializers(); }\n"
            "function _authorizeUpgrade(address) internal override\n"
            "    onlyRole(UPGRADER) {}"
        ),
        "checklist": ["Verify EIP-1967 admin is the timelock",
                      "Storage layout compatibility in CI"],
    },
    "bola": {
        "summary": "Authorise every object access against the caller, "
                   "not just authentication.",
        "python": (
            "obj = get_object_or_404(Order, id=order_id)\n"
            "if obj.owner_id != request.user.id:\n"
            "    raise PermissionDenied()"
        ),
        "checklist": ["Test id swapping with two accounts",
                      "Cover list, export and nested endpoints"],
    },
    "jwt-confusion": {
        "summary": "Pin the expected algorithm and key type; never let "
                   "the token choose.",
        "python": (
            "claims = jwt.decode(token, public_key,\n"
            "                    algorithms=[\"RS256\"],\n"
            "                    audience=\"api\", issuer=\"auth\")"
        ),
        "checklist": ["Reject alg none explicitly",
                      "Ignore kid, jku and x5u from untrusted tokens"],
    },
    "siwe-replay": {
        "summary": "Verify SIWE domain, chain id, expiration and a single "
                   "use server issued nonce.",
        "python": (
            "nonce = session.pop(\"siwe_nonce\", None)\n"
            "message.verify(signature, domain=EXPECTED_DOMAIN,\n"
            "               nonce=nonce)  # raises on mismatch or expiry"
        ),
        "checklist": ["Rotate nonce after every login attempt",
                      "Bind the session to the verified address"],
    },
    "xss": {
        "summary": "Encode output for its context and sanitise any HTML "
                   "that must be rendered.",
        "javascript": (
            "element.textContent = userInput; // never innerHTML\n"
            "const clean = DOMPurify.sanitize(html);"
        ),
        "checklist": ["Add a Content-Security-Policy",
                      "Set HttpOnly and SameSite on session cookies"],
    },
    "sqli": {
        "summary": "Use parameterised queries everywhere; never build SQL "
                   "by string concatenation.",
        "python": (
            "cursor.execute(\n"
            "    \"SELECT * FROM users WHERE id = %s\", (user_id,))"
        ),
        "checklist": ["Audit ORM raw() and extra() call sites",
                      "Least privilege database account"],
    },
    "ssrf": {
        "summary": "Allowlist outbound hosts and block private ranges "
                   "after DNS resolution.",
        "python": (
            "host = urlparse(url).hostname\n"
            "if host not in ALLOWED_HOSTS:\n"
            "    raise ValueError(\"host not allowed\")"
        ),
        "checklist": ["Disable redirects to unvalidated hosts",
                      "Block cloud metadata addresses"],
    },
    "flash-loan": {
        "summary": "Do not let same transaction balances satisfy stake, "
                   "voting or price checks; use snapshots and TWAPs.",
        "solidity": (
            "uint256 votes = token.getPastVotes(account,\n"
            "    proposal.snapshotBlock); // before this transaction"
        ),
        "checklist": ["Snapshot governance power at proposal creation",
                      "Price collateral from TWAP or Chainlink"],
    },
    "vault-inflation": {
        "summary": "Use virtual shares offset so donation cannot inflate "
                   "the exchange rate against the next depositor.",
        "solidity": (
            "function _decimalsOffset() internal pure override\n"
            "    returns (uint8) { return 6; } // EIP-4626 virtual shares"
        ),
        "checklist": ["Seed dead shares at deployment",
                      "Rounding always favours the vault"],
    },
}

_FIX_ALIASES = {
    "idor": "bola",
    "broken-access-control": "access-control",
    "oracle": "oracle-manipulation",
    "price-oracle-manipulation": "oracle-manipulation",
    "unchecked-call": "unchecked-external-call",
    "sql-injection": "sqli",
    "cross-site-scripting": "xss",
    "jwt": "jwt-confusion",
    "siwe": "siwe-replay",
    "replay": "signature-replay",
}


def fix_suggestions(vuln_class: str) -> dict[str, Any]:
    """Code level remediation guidance for a vulnerability class.

    Unknown classes get an honest generic entry rather than a fabricated
    snippet.
    """
    key = str(vuln_class).strip().lower().replace("_", "-").replace(" ", "-")
    key = _FIX_ALIASES.get(key, key)
    entry = FIX_SUGGESTIONS.get(key)
    if entry is None:
        return {
            "vuln_class": key,
            "summary": "No curated snippet for this class yet. State the "
                       "root cause, the smallest code change that removes "
                       "it, and a regression test that fails before the "
                       "fix and passes after.",
            "checklist": ["Add a regression test for the exact PoC",
                          "Review sibling code paths for the same flaw"],
        }
    result = dict(entry)
    result["vuln_class"] = key
    result["checklist"] = list(entry.get("checklist", []))
    return result


# -- submission adapters ---------------------------------------------------

Transport = Callable[[str, str, dict[str, str], dict[str, Any]], Any]


def _default_transport(method: str, url: str, headers: dict[str, str],
                       body: dict[str, Any]) -> tuple[int, Any]:
    """Real HTTP transport. Only reached after every gate has passed."""
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={**headers, "Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8", "replace")
            return response.status, _maybe_json(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return exc.code, _maybe_json(raw)


def _maybe_json(raw: str) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return raw


def _redact(headers: dict[str, str]) -> dict[str, str]:
    redacted = {}
    for key, value in headers.items():
        if key.lower() in ("authorization", "x-api-key", "api-key"):
            scheme = value.split(" ", 1)[0] if " " in value else ""
            redacted[key] = (scheme + " <redacted>").strip()
        else:
            redacted[key] = value
    return redacted


class SubmissionAdapter:
    """Base adapter. Subclasses build the platform request.

    ``env`` is injectable for tests; by default the process environment
    is read at submit time. ``transport`` is injectable so tests can
    capture the exact request without any network access.
    """

    platform = "generic"
    credential_env: tuple[str, ...] = ()

    def __init__(self, dry_run: bool = True,
                 env: dict[str, str] | None = None,
                 transport: Transport | None = None) -> None:
        self.dry_run = bool(dry_run)
        self._env = env
        self.transport = transport or _default_transport

    @property
    def env(self) -> dict[str, str]:
        return self._env if self._env is not None else dict(os.environ)

    def build_request(self, report: str,
                      finding: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def missing_credentials(self) -> list[str]:
        env = self.env
        return [name for name in self.credential_env
                if not str(env.get(name, "")).strip()]

    def submit(self, report: str, finding: Any,
               human_approved: bool = False,
               transport: Transport | None = None,
               dry_run: bool | None = None) -> dict[str, Any]:
        """Submit, or explain exactly why not.

        Returns {status, platform, reason, request_preview, response}
        where status is dry_run, refused, submitted or error. The
        request preview always has credentials redacted.
        """
        data = _as_dict(finding)
        effective_dry = self.dry_run if dry_run is None else bool(dry_run)
        request = self.build_request(str(report), data)
        preview = {
            "method": request["method"],
            "url": request["url"],
            "headers": _redact(request.get("headers", {})),
            "body": request.get("body", {}),
        }
        base = {"platform": self.platform, "request_preview": preview,
                "response": None}

        if effective_dry:
            return {**base, "status": "dry_run",
                    "reason": "dry run: no request was sent"}
        if not human_approved:
            return {**base, "status": "refused",
                    "reason": "human_approved=True is required before "
                              "any real submission"}
        missing = self.missing_credentials()
        if missing:
            return {**base, "status": "refused",
                    "reason": "missing environment credentials: "
                              + ", ".join(missing)}
        blocker = request.get("blocker")
        if blocker:
            return {**base, "status": "refused", "reason": blocker}

        send = transport or self.transport
        try:
            result = send(request["method"], request["url"],
                          dict(request.get("headers", {})),
                          request.get("body", {}))
        except Exception as exc:  # transport failure is reported, not raised
            return {**base, "status": "error",
                    "reason": f"transport error: {exc}"}
        status_code, response_body = _normalise_response(result)
        if 200 <= status_code < 300:
            return {**base, "status": "submitted",
                    "reason": f"platform accepted the report "
                              f"(HTTP {status_code})",
                    "response": {"status_code": status_code,
                                 "body": response_body}}
        return {**base, "status": "error",
                "reason": f"platform returned HTTP {status_code}",
                "response": {"status_code": status_code,
                             "body": response_body}}


def _normalise_response(result: Any) -> tuple[int, Any]:
    if isinstance(result, tuple) and len(result) == 2:
        return int(result[0]), result[1]
    if isinstance(result, dict):
        return int(result.get("status_code", result.get("status", 0))), \
            result.get("body", result)
    status = getattr(result, "status_code", getattr(result, "status", 0))
    return int(status), getattr(result, "body", None)


def _severity_rating(severity: str) -> str:
    return {"critical": "critical", "high": "high", "medium": "medium",
            "low": "low", "informational": "none"}.get(
                str(severity).lower(), "medium")


class HackerOneAdapter(SubmissionAdapter):
    """HackerOne API: basic auth (username + API token), JSON:API body.

    Env: HACKERONE_USERNAME, HACKERONE_API_TOKEN, optional
    HACKERONE_PROGRAM_HANDLE (or finding["program_handle"]) and
    HACKERONE_API_URL override.
    """

    platform = "hackerone"
    credential_env = ("HACKERONE_USERNAME", "HACKERONE_API_TOKEN")
    default_url = "https://api.hackerone.com/v1/hackers/reports"

    def build_request(self, report: str,
                      finding: dict[str, Any]) -> dict[str, Any]:
        env = self.env
        username = env.get("HACKERONE_USERNAME", "")
        token = env.get("HACKERONE_API_TOKEN", "")
        auth = base64.b64encode(
            f"{username}:{token}".encode("utf-8")).decode("ascii")
        attributes: dict[str, Any] = {
            "title": finding.get("title", "Untitled finding"),
            "vulnerability_information": report,
            "severity_rating": _severity_rating(finding.get("severity", "")),
        }
        cwe_match = re.search(r"(\d+)", str(finding.get("cwe", "")))
        if cwe_match:
            attributes["weakness_id"] = int(cwe_match.group(1))
        body: dict[str, Any] = {"data": {"type": "report",
                                         "attributes": attributes}}
        handle = finding.get("program_handle") \
            or env.get("HACKERONE_PROGRAM_HANDLE", "")
        if handle:
            body["data"]["relationships"] = {
                "program": {"data": {"type": "program", "id": str(handle)}}}
        return {
            "method": "POST",
            "url": env.get("HACKERONE_API_URL") or self.default_url,
            "headers": {"Authorization": f"Basic {auth}",
                        "Accept": "application/json"},
            "body": body,
        }


class HackenProofAdapter(SubmissionAdapter):
    """HackenProof API: bearer token auth.

    Env: HACKENPROOF_API_KEY, optional HACKENPROOF_API_URL override and
    HACKENPROOF_PROGRAM_ID (or finding["program_id"]).
    """

    platform = "hackenproof"
    credential_env = ("HACKENPROOF_API_KEY",)
    default_url = "https://hackenproof.com/api/v1/reports"

    def build_request(self, report: str,
                      finding: dict[str, Any]) -> dict[str, Any]:
        env = self.env
        body: dict[str, Any] = {
            "title": finding.get("title", "Untitled finding"),
            "description": report,
            "severity": _severity_rating(finding.get("severity", "")),
            "cwe": finding.get("cwe", ""),
            "component": finding.get("component", ""),
            "proof_of_concept": finding.get("poc_evidence", ""),
            "poc_steps": finding.get("poc_steps", []),
        }
        program_id = finding.get("program_id") \
            or env.get("HACKENPROOF_PROGRAM_ID", "")
        if program_id:
            body["program_id"] = str(program_id)
        return {
            "method": "POST",
            "url": env.get("HACKENPROOF_API_URL") or self.default_url,
            "headers": {
                "Authorization": f"Bearer {env.get('HACKENPROOF_API_KEY', '')}",
                "Accept": "application/json",
            },
            "body": body,
        }


class ImmunefiAdapter(SubmissionAdapter):
    """Immunefi submission.

    Immunefi reports are normally filed through the web dashboard; there
    is no public self serve submission endpoint assumed here. This
    adapter therefore requires an explicitly configured endpoint via
    IMMUNEFI_API_URL plus IMMUNEFI_API_KEY, and refuses honestly when the
    endpoint is unconfigured instead of pretending to submit.
    """

    platform = "immunefi"
    credential_env = ("IMMUNEFI_API_KEY", "IMMUNEFI_API_URL")

    def build_request(self, report: str,
                      finding: dict[str, Any]) -> dict[str, Any]:
        env = self.env
        url = env.get("IMMUNEFI_API_URL", "")
        body: dict[str, Any] = {
            "title": finding.get("title", "Untitled finding"),
            "description": report,
            "severity": _severity_rating(finding.get("severity", "")),
            "cwe": finding.get("cwe", ""),
            "component": finding.get("component", ""),
            "proof_of_concept": finding.get("poc_evidence", ""),
            "poc_steps": finding.get("poc_steps", []),
        }
        program = finding.get("program") or env.get("IMMUNEFI_PROGRAM", "")
        if program:
            body["program"] = str(program)
        request: dict[str, Any] = {
            "method": "POST",
            "url": url or "unconfigured: set IMMUNEFI_API_URL",
            "headers": {
                "Authorization": f"Bearer {env.get('IMMUNEFI_API_KEY', '')}",
                "Accept": "application/json",
            },
            "body": body,
        }
        if not url:
            request["blocker"] = (
                "Immunefi endpoint unconfigured: set IMMUNEFI_API_URL to "
                "an authorised submission endpoint, or file the report "
                "manually through the Immunefi dashboard")
        return request


ADAPTERS: dict[str, type[SubmissionAdapter]] = {
    "hackerone": HackerOneAdapter,
    "hackenproof": HackenProofAdapter,
    "immunefi": ImmunefiAdapter,
}


def get_adapter(platform: str, **kwargs: Any) -> SubmissionAdapter:
    cls = ADAPTERS.get(str(platform).lower())
    if cls is None:
        raise ValueError(
            f"unknown platform {platform!r}; choose from {sorted(ADAPTERS)}")
    return cls(**kwargs)
