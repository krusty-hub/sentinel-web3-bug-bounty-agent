"""JWT inspection and tampering helpers for authorized testing.

Pure stdlib. These helpers only construct tokens from operator-supplied
payloads and secrets; they never fetch keys or credentials from a target.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from typing import Any

_SENSITIVE_CLAIMS = {
    "password", "passwd", "secret", "client_secret", "private_key",
    "api_key", "apikey", "access_token", "refresh_token", "ssn",
    "credit_card", "card_number", "mnemonic", "seed", "service_role",
}
_KID_INJECTION_CHARS = ("../", "..\\", "'", '"', ";", "|", "`", "$(", "\x00", "\n", "union", "select")


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decode unpadded (or padded) base64url, raising ValueError if invalid."""
    if not isinstance(value, str):
        raise ValueError("base64url input must be str")
    text = value.strip()
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64url: {value!r}") from exc


def _encode_json(obj: dict[str, Any]) -> str:
    return b64url_encode(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode())


def _secret_bytes(secret: str | bytes) -> bytes:
    return secret.encode() if isinstance(secret, str) else bytes(secret)


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Return (header, payload, signature_b64) without verifying anything."""
    if not isinstance(token, str):
        raise ValueError("token must be str")
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must have three dot-separated parts")
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("JWT header/payload is not valid base64url JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return header, payload, parts[2]


def make_none_token(payload: dict[str, Any], header: dict[str, Any] | None = None) -> str:
    """Build an unsigned alg=none token for testing server acceptance."""
    hdr = dict(header or {})
    hdr["alg"] = "none"
    hdr.setdefault("typ", "JWT")
    return f"{_encode_json(hdr)}.{_encode_json(dict(payload))}."


def tamper_claims(token: str, changes: dict[str, Any]) -> str:
    """Return token with payload claims changed, alg and signature kept.

    Keeping the original signature is deliberate: a correct server must
    reject the result, which is exactly what an authorized test checks.
    A change value of None removes the claim.
    """
    header, payload, signature = decode_jwt(token)
    new_payload = dict(payload)
    for key, value in changes.items():
        if value is None:
            new_payload.pop(key, None)
        else:
            new_payload[key] = value
    return f"{_encode_json(header)}.{_encode_json(new_payload)}.{signature}"


def hs256_sign(payload: dict[str, Any], secret: str | bytes,
               header: dict[str, Any] | None = None) -> str:
    """Sign payload with HS256 using an operator-supplied secret."""
    hdr = dict(header or {})
    hdr["alg"] = "HS256"
    hdr.setdefault("typ", "JWT")
    signing_input = f"{_encode_json(hdr)}.{_encode_json(dict(payload))}"
    sig = hmac.new(_secret_bytes(secret), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(sig)}"


def alg_confusion_token(payload: dict[str, Any], public_key_pem_bytes: bytes) -> str:
    """HS256 token using RSA/EC public key bytes as the HMAC secret.

    Tests RS256 to HS256 algorithm confusion where a server mistakenly
    uses its public key as a symmetric secret. The public key must be
    supplied by the operator from a public source.
    """
    if not public_key_pem_bytes:
        raise ValueError("public_key_pem_bytes must not be empty")
    return hs256_sign(payload, bytes(public_key_pem_bytes))


def verify_hs256(token: str, secret: str | bytes) -> bool:
    """True only if alg is HS256 and the signature matches secret."""
    try:
        header, _payload, signature = decode_jwt(token)
    except ValueError:
        return False
    if str(header.get("alg", "")).upper() != "HS256":
        return False
    signing_input = token.strip().rsplit(".", 1)[0]
    expected = hmac.new(_secret_bytes(secret), signing_input.encode(), hashlib.sha256).digest()
    try:
        actual = b64url_decode(signature)
    except ValueError:
        return False
    return hmac.compare_digest(expected, actual)


def analyze_jwt(token: str, now: float | None = None) -> list[dict[str, Any]]:
    """Static findings for a token. No network, no verification claim."""
    findings: list[dict[str, Any]] = []

    def add(code: str, severity: str, detail: str) -> None:
        findings.append({"code": code, "severity": severity, "detail": detail})

    try:
        header, payload, signature = decode_jwt(token)
    except ValueError as exc:
        return [{"code": "malformed_jwt", "severity": "low", "detail": str(exc)}]

    alg = str(header.get("alg", ""))
    if alg.lower() == "none":
        add("none_alg", "high", "alg is none; token is unsigned")
    elif not alg:
        add("missing_alg", "medium", "header has no alg")
    elif alg.upper().startswith("HS"):
        add("symmetric_alg", "low",
            f"alg {alg} is symmetric; check secret strength and alg confusion")
    if alg.lower() != "none" and not signature:
        add("empty_signature", "high", "signature part is empty for a signed alg")

    kid = header.get("kid")
    if kid is not None:
        kid_text = str(kid)
        hits = [c for c in _KID_INJECTION_CHARS if c.lower() in kid_text.lower()]
        if hits:
            add("kid_injection_chars", "high",
                f"kid contains injection-like characters: {hits!r}")
        else:
            add("kid_present", "low", "kid header present; verify strict key lookup")
    for field in ("jku", "x5u"):
        if header.get(field):
            add(f"{field}_present", "high",
                f"{field} header points at an external key URL; verify allowlist")
    if header.get("x5c"):
        add("x5c_present", "medium", "x5c embedded certificate present; verify chain pinning")

    current = time.time() if now is None else now
    exp = payload.get("exp")
    if exp is None:
        add("missing_exp", "medium", "payload has no exp claim; token may never expire")
    elif isinstance(exp, (int, float)):
        if exp < current:
            add("expired", "low", "exp is in the past")
        iat = payload.get("iat")
        if isinstance(iat, (int, float)) and exp - iat > 30 * 24 * 3600:
            add("long_lived", "medium", "exp minus iat exceeds 30 days")
    else:
        add("non_numeric_exp", "medium", "exp claim is not numeric")
    if "iat" not in payload:
        add("missing_iat", "low", "payload has no iat claim")

    for key in sorted(payload):
        if key.lower() in _SENSITIVE_CLAIMS:
            add("sensitive_claim", "high", f"sensitive claim present: {key}")
    role = str(payload.get("role", "")).lower()
    if role in ("service_role", "admin", "superuser", "root"):
        add("privileged_role_claim", "medium",
            f"role claim is privileged: {role}; confirm this token is not client exposed")
    return findings
