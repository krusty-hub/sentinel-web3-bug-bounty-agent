"""Authentication checks: logout, reset tokens, OAuth, SIWE, fixation.

Active checks follow the same contract as sentinel.web2: authorized=True
explicitly, scope match, operator-supplied sessions only, benign markers.
Offline analyzers (entropy, OAuth URL, SIWE) send no requests.
SIWE validation here checks message fields only. It does NOT verify the
signature, and says so in every result.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .web2 import Session, TestResult, _call, _evidence, _finding, _require_authorized, _require_scope, _resp_text, _session_headers


def logout_invalidation(client: Any, scope: Any, session: Session, logout_url: str,
                        protected_url: str, authorized: bool = False,
                        method: str = "POST") -> TestResult:
    """After logout, the same operator session must stop working."""
    _require_authorized(authorized, False)
    _require_scope(scope, logout_url)
    _require_scope(scope, protected_url)
    headers = _session_headers(session)
    before = _call(client, "GET", protected_url, headers)
    logout_resp = _call(client, method, logout_url, headers)
    after = _call(client, "GET", protected_url, headers)
    after_status, after_body = int(after.status), _resp_text(after)
    evidence = {
        "session": session.name,
        "protected_before": _evidence("GET", protected_url, before),
        "logout": _evidence(method, logout_url, logout_resp),
        "protected_after": _evidence("GET", protected_url, after),
    }
    if int(before.status) not in range(200, 300):
        verdict, finding = "inconclusive", None
        evidence["note"] = "protected URL was not reachable before logout"
    elif 200 <= after_status < 300 and "login" not in after_body.lower():
        verdict, finding = "confirmed", _finding(
            "Session not invalidated on logout", "medium", "CWE-613", protected_url,
            "The same session still accesses a protected resource after logout.",
            "Invalidate the session server-side on logout and rotate identifiers.")
    elif after_status in (401, 403) or "login" in after_body.lower():
        verdict, finding = "not_vulnerable", None
    else:
        verdict, finding = "inconclusive", None
    return TestResult("logout_invalidation", protected_url, verdict, evidence, finding)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def reset_token_entropy(tokens: list[str]) -> dict[str, Any]:
    """Offline entropy/pattern analysis of operator-collected reset tokens."""
    clean = [str(t) for t in (tokens or []) if str(t)]
    if not clean:
        return {"count": 0, "verdict": "inconclusive", "findings": ["no tokens supplied"],
                "estimated_bits_per_token": 0.0}
    lengths = [len(t) for t in clean]
    charset = set("".join(clean))
    charset_bits = math.log2(len(charset)) if len(charset) > 1 else 0.0
    min_bits = min(lengths) * charset_bits
    per_char = [_shannon_entropy(t) for t in clean]
    findings: list[str] = []
    if len(set(clean)) != len(clean):
        findings.append("duplicate tokens observed")
    if min_bits < 64:
        findings.append(f"estimated entropy below 64 bits ({min_bits:.1f})")
    if all(t.isdigit() for t in clean):
        findings.append("tokens are numeric only")
    if all(re.fullmatch(r"[0-9a-fA-F]+", t) for t in clean):
        findings.append("tokens are hex only; check length gives enough bits")
    # Sequential / timestamp-like patterns.
    numeric = []
    for t in clean:
        m = re.search(r"\d{6,}", t)
        if m:
            numeric.append(int(m.group(0)))
    if len(numeric) >= 2:
        diffs = [b - a for a, b in zip(numeric, numeric[1:])]
        if diffs and all(0 < d < 100000 for d in diffs):
            findings.append("embedded numbers increase monotonically; possible timestamp/counter")
    common_prefix = clean[0]
    for t in clean[1:]:
        while common_prefix and not t.startswith(common_prefix):
            common_prefix = common_prefix[:-1]
    if len(common_prefix) >= 4 and len(clean) > 1:
        findings.append(f"shared prefix of length {len(common_prefix)} across tokens")
    verdict = "weak" if (min_bits < 64 or "duplicate tokens observed" in findings) else "ok"
    return {
        "count": len(clean), "lengths": lengths, "charset_size": len(charset),
        "estimated_bits_per_token": round(min_bits, 1),
        "mean_per_char_entropy": round(sum(per_char) / len(per_char), 3),
        "duplicates": len(clean) - len(set(clean)),
        "shared_prefix_length": len(common_prefix) if len(clean) > 1 else 0,
        "findings": findings, "verdict": verdict,
        "note": "estimate only; confirm generation uses a CSPRNG with at least 128 bits",
    }


def oauth_validation(authorize_url: str) -> dict[str, Any]:
    """Offline OAuth authorize URL checks plus a redirect_uri test planner."""
    parsed = urlparse(authorize_url)
    params = dict(parse_qsl(parsed.query))
    checks: list[dict[str, Any]] = []
    findings: list[str] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})
        if not ok:
            findings.append(f"{name}: {detail}")

    state = params.get("state", "")
    check("state_present", bool(state), "state parameter present" if state else "state missing (CSRF risk)")
    if state:
        check("state_entropy", len(state) >= 16,
              f"state length {len(state)}" + ("" if len(state) >= 16 else "; use at least 16 random chars"))
    redirect = params.get("redirect_uri", "")
    check("redirect_uri_present", bool(redirect), redirect or "redirect_uri missing")
    if redirect:
        rp = urlparse(redirect)
        check("redirect_uri_https", rp.scheme == "https" or rp.hostname in ("localhost", "127.0.0.1"),
              f"redirect_uri scheme is {rp.scheme or 'none'}")
        check("redirect_uri_no_wildcard", "*" not in redirect, "wildcard in redirect_uri" if "*" in redirect else "no wildcard")
        check("redirect_uri_no_fragment", not rp.fragment, "fragment in redirect_uri" if rp.fragment else "no fragment")
    check("response_type_code", params.get("response_type") == "code",
          f"response_type={params.get('response_type')!r}; prefer code with PKCE")
    check("pkce_present", bool(params.get("code_challenge")),
          "code_challenge present" if params.get("code_challenge") else "no PKCE code_challenge")
    if params.get("code_challenge"):
        check("pkce_s256", params.get("code_challenge_method", "S256") == "S256",
              f"code_challenge_method={params.get('code_challenge_method')!r}")
    planner = []
    if redirect:
        rp = urlparse(redirect)
        variants = [
            ("subdomain_prefix", f"{rp.scheme}://evil.{rp.netloc}{rp.path}"),
            ("path_traversal_suffix", f"{redirect}/../evil"),
            ("open_redirect_param", f"{redirect}?next=https://sentinel-canary.example/"),
            ("scheme_downgrade", redirect.replace("https://", "http://", 1)),
            ("userinfo_trick", f"{rp.scheme}://{rp.netloc}@sentinel-canary.example{rppath(rp)}"),
        ]
        planner = [{"case": name, "redirect_uri": value,
                    "expect": "authorization server rejects with redirect_uri error"}
                   for name, value in variants]
    return {"authorize_url": authorize_url, "params": sorted(params),
            "checks": checks, "findings": findings,
            "redirect_uri_planner": planner,
            "note": "planner only; run variants against your own client registration"}


def rppath(parsed: Any) -> str:
    return parsed.path or "/"


# --------------------------------------------------------------------------
# SIWE (EIP-4361) message parsing/validation, no signature verification
# --------------------------------------------------------------------------

_SIWE_HEADER_RE = re.compile(r"^(?P<domain>\S+) wants you to sign in with your Ethereum account:$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def parse_siwe_message(text: str) -> dict[str, Any]:
    """Parse an EIP-4361 message into fields. Raises ValueError if malformed."""
    lines = [line.rstrip("\n") for line in str(text).strip().splitlines()]
    if len(lines) < 3:
        raise ValueError("SIWE message too short")
    header = _SIWE_HEADER_RE.match(lines[0].strip())
    if not header:
        raise ValueError("SIWE header line not recognised")
    address = lines[1].strip()
    if not _ADDRESS_RE.match(address):
        raise ValueError("SIWE address line is not an Ethereum address")
    fields: dict[str, Any] = {"domain": header.group("domain"), "address": address,
                              "statement": None, "resources": []}
    key_map = {"URI": "uri", "Version": "version", "Chain ID": "chain_id",
               "Nonce": "nonce", "Issued At": "issued_at",
               "Expiration Time": "expiration_time", "Not Before": "not_before",
               "Request ID": "request_id"}
    statement_lines: list[str] = []
    in_resources = False
    for raw in lines[2:]:
        line = raw.strip()
        if not line:
            continue
        if line == "Resources:":
            in_resources = True
            continue
        if in_resources and line.startswith("- "):
            fields["resources"].append(line[2:].strip())
            continue
        matched = False
        for label, key in key_map.items():
            if line.startswith(label + ":"):
                value = line.split(":", 1)[1].strip()
                fields[key] = int(value) if key == "chain_id" and value.isdigit() else value
                matched = True
                break
        if not matched:
            statement_lines.append(line)
    if statement_lines:
        fields["statement"] = " ".join(statement_lines)
    for required in ("uri", "version", "chain_id", "nonce", "issued_at"):
        if required not in fields:
            raise ValueError(f"SIWE message missing required field: {required}")
    return fields


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def validate_siwe(message: str | dict[str, Any], expected_domain: str,
                  nonce_seen: set[str] | None = None,
                  now: datetime | None = None) -> dict[str, Any]:
    """Field-level SIWE checks: domain, nonce replay, expiry, version.

    Signature verification is NOT performed here; the caller must verify
    the signature against the address (EOA or ERC-1271) separately.
    nonce_seen is read, not mutated; record the nonce after acceptance.
    """
    errors: list[str] = []
    warnings: list[str] = []
    try:
        fields = parse_siwe_message(message) if isinstance(message, str) else dict(message)
    except ValueError as exc:
        return {"valid": False, "errors": [str(exc)], "warnings": [], "fields": {},
                "signature_verified": False,
                "note": "signature not verified by this helper"}
    if fields.get("domain") != expected_domain:
        errors.append(f"domain mismatch: {fields.get('domain')!r} != {expected_domain!r}")
    uri_host = urlparse(str(fields.get("uri", ""))).hostname
    if uri_host and uri_host != expected_domain.split(":")[0]:
        warnings.append(f"URI host {uri_host!r} differs from expected domain")
    nonce = str(fields.get("nonce", ""))
    if len(nonce) < 8:
        errors.append("nonce shorter than 8 characters")
    if nonce_seen is not None and nonce in nonce_seen:
        errors.append("nonce already seen; replay rejected")
    if str(fields.get("version")) != "1":
        errors.append(f"unsupported SIWE version: {fields.get('version')!r}")
    if not _ADDRESS_RE.match(str(fields.get("address", ""))):
        errors.append("invalid address")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    issued = _parse_time(fields.get("issued_at"))
    if issued is None:
        errors.append("issued_at unparseable")
    elif issued > current:
        errors.append("issued_at is in the future")
    expiry = _parse_time(fields.get("expiration_time"))
    if fields.get("expiration_time") and expiry is None:
        errors.append("expiration_time unparseable")
    elif expiry is not None and expiry <= current:
        errors.append("message expired")
    not_before = _parse_time(fields.get("not_before"))
    if not_before is not None and not_before > current:
        errors.append("message not yet valid (not_before)")
    return {"valid": not errors, "errors": errors, "warnings": warnings,
            "fields": fields, "signature_verified": False,
            "note": "signature not verified by this helper; verify separately"}


def session_fixation_check(before_cookie: str | None = None,
                           after_cookie: str | None = None,
                           cookie_name: str = "session") -> dict[str, Any]:
    """Planner, or verdict from observed pre/post-login cookie values.

    Pass the operator's own session cookie value before and after login.
    Same value after login means the identifier was not rotated.
    """
    planner = [
        "Record the session cookie value before login (operator account).",
        "Log in with the operator account.",
        "Record the session cookie value after login.",
        "Pass both values here; identical values indicate fixation risk.",
        "Also confirm the pre-login value no longer authenticates.",
    ]
    if before_cookie is None or after_cookie is None:
        return {"verdict": "inconclusive", "cookie_name": cookie_name,
                "planner": planner, "note": "supply before/after cookie values"}
    rotated = before_cookie != after_cookie
    return {"verdict": "not_vulnerable" if rotated else "confirmed",
            "cookie_name": cookie_name, "rotated": rotated, "planner": planner,
            "finding": None if rotated else _finding(
                "Session fixation: identifier not rotated on login", "medium",
                "CWE-384", cookie_name,
                "Session cookie value is identical before and after login.",
                "Rotate the session identifier on authentication.")}
