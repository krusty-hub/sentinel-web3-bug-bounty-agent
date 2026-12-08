"""Generic multi-language source analysis for non-Solidity targets.

SENTINEL originally understood Solidity and JS bundles only. Many bounty
targets are node software in C++, Go, Rust, Python, or TypeScript. This
module gives the hunter agents a conservative, high-signal static pass over
those codebases. It reads source as text only. It never builds, imports, or
executes target code.

Findings are hypotheses. Confidence is capped below the validation gate, so
nothing here is reported without separate PoC evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .models import Finding
from .secrets import classify_bundle

SOURCE_EXTENSIONS = {
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp", ".go": "go", ".rs": "rust",
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".jsx": "javascript", ".java": "java",
    ".rb": "ruby", ".php": "php",
}
SKIP_DIRS = {".git", "node_modules", "vendor", "depends", "__pycache__",
             ".venv", "venv", "target", "build", "dist", ".next",
             "third_party", "thirdparty", "external", "secp256k1",
             "leveldb", "univalue", "crc32c", "minisketch", "locale"}
TEST_DIRS = {"test", "tests", "testing", "fixtures", "testdata", "fuzz",
             "benchmark", "bench"}


@dataclass(frozen=True)
class SourceFile:
    path: str
    language: str
    text: str


@dataclass(frozen=True)
class _Rule:
    detector: str
    languages: frozenset[str]
    pattern: re.Pattern[str]
    title: str
    severity: str
    cwe: str
    vuln_class: str
    root_cause: str
    impact: str
    remediation: str
    confidence: float
    guard: re.Pattern[str] | None = None


def _rule(detector, languages, pattern, title, severity, cwe, vuln_class,
          root_cause, impact, remediation, confidence, guard=None):
    return _Rule(detector, frozenset(languages), re.compile(pattern), title,
                 severity, cwe, vuln_class, root_cause, impact, remediation,
                 confidence, re.compile(guard) if guard else None)


_RULES = [
    _rule("cpp_unbounded_copy", ("c", "cpp"),
          r"\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(",
          "Unbounded string copy in native code", "high", "CWE-120",
          "buffer_overflow",
          "Unbounded C string function can write past the destination buffer",
          "Memory corruption, crash, or code execution if attacker controlled data reaches the call.",
          "Use bounded alternatives with explicit destination capacity and reject oversized input.",
          0.62),
    _rule("native_shell_command", ("c", "cpp", "go", "rust", "python",
                                   "javascript", "typescript"),
          r"(\bsystem\s*\(|\bpopen\s*\(|exec\.Command\s*\(\s*[\"'](?:sh|bash)[\"']|Command::new\s*\(\s*[\"'](?:sh|bash)[\"']|shell\s*=\s*True|child_process\.exec\s*\()",
          "Shell command execution surface", "high", "CWE-78",
          "command_injection",
          "Code invokes a shell or shell-like command execution path",
          "Command injection if any part of the command is attacker influenced.",
          "Execute a fixed binary with an argument array and validate every argument.",
          0.55),
    _rule("sql_string_construction", ("go", "python", "javascript",
                                       "typescript", "java", "php", "ruby"),
          r"(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,160}(\+|%s|%d|\$\{|fmt\.Sprintf|format\s*\()",
          "SQL query built by string construction", "high", "CWE-89",
          "sql_injection",
          "SQL text is assembled with interpolated values instead of bound parameters",
          "SQL injection if interpolated values are attacker influenced.",
          "Use parameterized queries or prepared statements for every value.",
          0.6, guard=r"(fmt\.Errorf|log\.|Errorf|panic\()"),
    _rule("tls_verification_disabled", ("go", "python", "javascript",
                                         "typescript", "rust", "java"),
          r"(InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|danger_accept_invalid_certs\s*\(\s*true)",
          "TLS certificate verification disabled", "high", "CWE-295",
          "tls_verification",
          "TLS peer verification is explicitly disabled",
          "Man in the middle attacks against the affected connection.",
          "Enable certificate and hostname verification with a pinned or system trust store.",
          0.68),
    _rule("weak_random_security", ("go", "python", "javascript",
                                    "typescript", "java", "php"),
          r"(?i)(math/rand|Math\.random|random\.random|rand\s*\()\b[^\n]{0,80}(token|secret|password|nonce|session|key|otp)",
          "Weak randomness near security material", "medium", "CWE-338",
          "weak_randomness",
          "Non-cryptographic randomness appears next to token, nonce, session, or key handling",
          "Predictable security values if the weak generator feeds the security decision.",
          "Use the operating system CSPRNG for tokens, nonces, keys, and session identifiers.",
          0.55),
    _rule("unsafe_deserialization", ("python", "java", "php", "ruby"),
          r"(pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|unserialize\s*\(|Marshal\.load\s*\(|ObjectInputStream)",
          "Unsafe deserialization of external data", "high", "CWE-502",
          "deserialization",
          "A deserializer that can construct arbitrary objects is used",
          "Remote code execution or object injection if input is attacker controlled.",
          "Use a data-only format such as JSON with schema validation, or a safe loader.",
          0.62),
    _rule("dynamic_code_execution", ("python", "javascript", "typescript",
                                      "php", "ruby"),
          r"(?<![\w.])(eval|exec)\s*\(\s*[^\"')\s][^)]*\)",
          "Dynamic code execution with non-literal input", "high", "CWE-95",
          "code_injection",
          "eval or exec receives a non-literal expression",
          "Code injection if the expression is attacker influenced.",
          "Remove dynamic evaluation and dispatch through a fixed allowlist.",
          0.58),
    _rule("jwt_decode_without_verify", ("javascript", "typescript", "python",
                                         "go"),
          r"(jwt\.decode\s*\(|DecodeUnverified|ParseUnverified)",
          "JWT decoded without signature verification", "high", "CWE-347",
          "auth_bypass",
          "JWT claims are decoded through an unverified path",
          "Authentication or authorization bypass if claims drive access decisions.",
          "Verify signature, issuer, audience, expiry, and algorithm before trusting claims.",
          0.6),
    _rule("mongo_regex_user_input", ("javascript", "typescript"),
          r"\$regex\s*:\s*(?!/)[A-Za-z_$][\w$.]*",
          "MongoDB regex built from a variable", "medium", "CWE-1333",
          "regex_dos",
          "A database regex is built from a variable instead of a fixed pattern",
          "Regex denial of service or unintended matching if the variable is user input.",
          "Escape user input, anchor the pattern, bound length, and prefer indexed equality or prefix search.",
          0.55),
    _rule("rust_unsafe_transmute", ("rust",),
          r"\bunsafe\s*\{[^}]{0,200}\btransmute\b",
          "Unsafe transmute in Rust code", "medium", "CWE-704",
          "memory_safety",
          "unsafe transmute reinterprets memory without compiler type checking",
          "Memory safety violation if sizes, alignment, or validity invariants are wrong.",
          "Use safe conversions such as from_le_bytes, TryFrom, or bytemuck with checked layouts.",
          0.5),
    _rule("go_unsafe_pointer", ("go",),
          r"\bunsafe\.Pointer\b",
          "unsafe.Pointer use in Go code", "medium", "CWE-119",
          "memory_safety",
          "unsafe.Pointer bypasses Go memory safety checks",
          "Memory corruption if lifetimes or bounds are mishandled.",
          "Prefer safe slices and encoding helpers, or document and test the invariants.",
          0.45),
    _rule("weak_hash_security", ("c", "cpp", "go", "rust", "python",
                                  "javascript", "typescript", "java"),
          r"(?i)\b(md5|sha1)\b[^\n]{0,80}(password|signature|token|secret|auth)",
          "Weak hash near security material", "medium", "CWE-327",
          "weak_crypto",
          "MD5 or SHA1 appears next to password, signature, token, or auth handling",
          "Collision or preimage weakness if the hash protects a security decision.",
          "Use SHA-256 or stronger for integrity and a password KDF for passwords.",
          0.52),
    _rule("assert_in_validation", ("c", "cpp", "rust"),
          r"\b(assert|assert!|debug_assert!)\s*\([^)]*(amount|balance|height|time|signature|valid|supply|reward)",
          "Assertion guards a validation invariant", "medium", "CWE-617",
          "reachable_assertion",
          "An assertion guards amount, balance, height, time, signature, supply, or reward validation",
          "Node crash or halted validation if peer supplied data can reach the assertion.",
          "Return a validation error for peer influenced conditions and reserve assertions for internal invariants.",
          0.48),
    _rule("go_pprof_import", ("go",),
          r'"net/http/pprof"',
          "pprof profiling handlers imported", "medium", "CWE-489",
          "debug_exposure",
          "net/http/pprof registers profiling handlers on the default mux",
          "Profiling and goroutine dumps exposed if the mux is publicly reachable.",
          "Serve pprof only on a loopback admin listener behind authentication.",
          0.58),
    _rule("cors_wildcard", ("go", "javascript", "typescript", "python", "java"),
          r"(Access-Control-Allow-Origin[^\n]{0,40}\*|AllowOrigins?[^\n]{0,40}\*|allowedOrigins?[^\n]{0,40}\*)",
          "Wildcard CORS origin", "medium", "CWE-942",
          "cors_misconfiguration",
          "CORS allows any origin",
          "Any website can read responses if credentials or sensitive data are involved.",
          "Allowlist exact trusted origins and never combine wildcard with credentials.",
          0.55),
    _rule("bind_all_interfaces", ("go", "python", "javascript", "typescript", "rust"),
          r"(ListenAndServe\s*\(\s*\"0\.0\.0\.0|bind\s*\([^)]*0\.0\.0\.0|host\s*=\s*['\"]0\.0\.0\.0)",
          "Service binds all network interfaces", "medium", "CWE-200",
          "network_exposure",
          "A listener binds 0.0.0.0 instead of loopback or a scoped interface",
          "Admin or internal endpoints may become publicly reachable.",
          "Bind loopback by default and expose only through an authenticated proxy.",
          0.5),
    _rule("unbounded_request_read", ("go", "python", "javascript", "typescript"),
          r"(io\.ReadAll\s*\(\s*\w+\.Body|ioutil\.ReadAll\s*\(\s*\w+\.Body|request\.get_data\s*\(\s*\))",
          "Unbounded request body read", "medium", "CWE-400",
          "resource_exhaustion",
          "Request body is read fully into memory without a size bound",
          "Memory exhaustion denial of service with oversized bodies.",
          "Wrap the body with a max-bytes reader and reject oversized requests.",
          0.57),
    _rule("http_client_no_timeout", ("go",),
          r"\bhttp\.(Get|Post|Head)\s*\(",
          "HTTP client call without timeout", "medium", "CWE-400",
          "resource_exhaustion",
          "Package level HTTP helpers use a client with no timeout",
          "Slow or hung upstreams can exhaust goroutines and connections.",
          "Use a dedicated http.Client with total and dial timeouts.",
          0.52),
    _rule("regex_compile_variable", ("go", "python", "javascript", "typescript"),
          r"(regexp\.Compile\s*\(\s*[A-Za-z_]|new RegExp\s*\(\s*[A-Za-z_$]|re\.compile\s*\(\s*[A-Za-z_])",
          "Regex compiled from a variable", "medium", "CWE-1333",
          "regex_dos",
          "A regular expression is compiled from a variable pattern",
          "Regex denial of service or unintended matching if the pattern is user input.",
          "Use fixed patterns, escape user input, and bound pattern length.",
          0.5),
    _rule("float_money_math", ("go", "cpp", "c", "rust", "python", "javascript", "typescript"),
          r"(?i)(float64|float32|double|f64|f32)\b[^\n]{0,60}(amount|balance|reward|fee|payout|price)|(amount|balance|reward|fee|payout|price)[^\n]{0,60}(float64|float32|double|f64|f32)\b",
          "Floating point used near money values", "medium", "CWE-682",
          "precision_loss",
          "Floating point types appear next to amount, balance, reward, fee, or payout handling",
          "Rounding errors can create or destroy value in accounting paths.",
          "Use integer smallest-unit arithmetic or a checked decimal type.",
          0.5),
    _rule("ignored_error_value_path", ("go",),
          r"(?i)(transfer|payout|reward|withdraw|claim|sign)[^\n]{0,80},\s*_\s*:=|,\s*_\s*:=\s*[^\n]{0,80}(transfer|payout|reward|withdraw|claim|sign)",
          "Error ignored on a value path", "high", "CWE-754",
          "unchecked_error",
          "An error return is discarded next to transfer, payout, reward, withdraw, claim, or signing code",
          "Failed value movement may be recorded as success, or the reverse.",
          "Check and propagate every error on value paths and make updates atomic.",
          0.56),
    _rule("cpp_memcpy_variable_length", ("c", "cpp"),
          r"\bmemcpy\s*\([^,]+,[^,]+,\s*(?!sizeof)[A-Za-z_][\w.\-]*\s*\)",
          "memcpy with variable length", "medium", "CWE-120",
          "buffer_overflow",
          "memcpy length comes from a variable with no visible destination bound",
          "Buffer overflow if the length can exceed the destination capacity.",
          "Clamp the length to destination capacity and reject oversized input.",
          0.5),
    _rule("cpp_narrowing_cast_value", ("c", "cpp"),
          r"(?i)static_cast<\s*(uint8_t|uint16_t|uint32_t|int|unsigned int)\s*>\s*\([^)]*(amount|balance|height|size|length|count|supply|reward|fee)",
          "Narrowing cast on a value field", "medium", "CWE-704",
          "integer_truncation",
          "A wider value field is cast to a narrower integer type",
          "Truncation can bypass limits or corrupt accounting for large values.",
          "Range check before casting, or keep the wider type end to end.",
          0.52),
]



def language_for_path(path: str | Path) -> str | None:
    return SOURCE_EXTENSIONS.get(Path(path).suffix.lower())


def collect_source_files(root: str | Path, *, include_tests: bool = False,
                         max_file_bytes: int = 2_000_000,
                         max_files: int = 20_000) -> list[SourceFile]:
    """Read a source tree as text. Never executes anything in it."""
    base = Path(root)
    if base.is_file():
        language = language_for_path(base)
        if language is None:
            return []
        return [SourceFile(str(base), language,
                           base.read_text(encoding="utf-8", errors="replace"))]
    files: list[SourceFile] = []
    for path in sorted(base.rglob("*")):
        if len(files) >= max_files:
            break
        if not path.is_file() or path.is_symlink():
            continue
        parts = {p.lower() for p in path.relative_to(base).parts[:-1]}
        if parts & SKIP_DIRS:
            continue
        if not include_tests and parts & TEST_DIRS:
            continue
        if not include_tests and re.search(
                r"(_test|_bench|bench_|test_|_spec)\.|(^|/)bench",
                path.name.lower()):
            continue
        language = language_for_path(path)
        if language is None:
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "\x00" in text[:4096]:
            continue
        files.append(SourceFile(str(path), language, text))
    return files


def map_source_surface(files: Iterable[SourceFile]) -> dict:
    files = list(files)
    languages: dict[str, int] = {}
    for item in files:
        languages[item.language] = languages.get(item.language, 0) + 1
    return {"source_files": len(files), "languages": languages,
            "paths": [item.path for item in files[:200]]}


_ATTACKER_HINTS = ("req.", "request", "param", "query", "input", "user",
                   "header", "cookie", "body", "form", "argv", "peer",
                   "remote", "untrusted", "external")
_INTERNAL_HINTS = ("table", "column", "constant", "config", "default",
                   "internal", "local", "test", "example", "placeholder")


def _context_confidence(base: float, line: str) -> float:
    """Adjust hypothesis confidence by visible data-origin hints."""
    low = line.lower()
    score = base
    if any(h in low for h in _ATTACKER_HINTS):
        score += 0.08
    if any(h in low for h in _INTERNAL_HINTS):
        score -= 0.12
    return round(max(0.2, min(score, 0.69)), 3)


def analyze_source_files(files: Iterable[SourceFile],
                         max_per_detector: int = 25) -> list[Finding]:
    """Run conservative detectors. One finding per detector and file."""
    findings: list[Finding] = []
    counts: dict[str, int] = {}
    for item in files:
        lines = item.text.splitlines()
        for rule in _RULES:
            if item.language not in rule.languages:
                continue
            if counts.get(rule.detector, 0) >= max_per_detector:
                continue
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith(("//", "#", "*", "/*")):
                    continue
                if not rule.pattern.search(line):
                    continue
                if rule.guard and rule.guard.search(line):
                    continue
                counts[rule.detector] = counts.get(rule.detector, 0) + 1
                findings.append(Finding(
                    title=f"{rule.title} in {Path(item.path).name}",
                    severity=rule.severity, cwe=rule.cwe,
                    component=f"{item.path}:{lineno}",
                    root_cause=f"{rule.root_cause} ({item.path}:{lineno})",
                    description=("Static source hypothesis from SENTINEL "
                                 "generic source analysis. Reachability and "
                                 "attacker control are not yet proven."),
                    impact=rule.impact, remediation=rule.remediation,
                    confidence=_context_confidence(rule.confidence, line),
                    evidence=f"{item.path}:{lineno}: {line.strip()[:240]}",
                    detector=f"source_{rule.detector}",
                    vuln_class=rule.vuln_class,
                    metadata={"language": item.language, "line": lineno,
                              "source_path": item.path}))
                break
        for hit in classify_bundle(item.text):
            if hit.classification != "secret":
                continue
            if hit.kind == "assigned_secret" and item.language in (
                    "c", "cpp", "java", "rust"):
                continue
            if counts.get("source_secret", 0) >= max_per_detector:
                break
            counts["source_secret"] = counts.get("source_secret", 0) + 1
            findings.append(Finding(
                title=f"Secret material in source file ({hit.kind})",
                severity="high", cwe="CWE-798",
                component=f"{item.path}:{hit.line}",
                root_cause=f"{hit.kind} present in source at {item.path}:{hit.line}",
                description="Credential classified as secret in source. It was not used.",
                impact="Anyone with the source can extract and abuse the credential.",
                remediation="Remove, rotate, and load the credential from a secrets manager.",
                confidence=min(hit.confidence, 0.69),
                evidence=f"{hit.kind} at {item.path}:{hit.line}: {hit.redacted}",
                detector="source_secret_classifier",
                vuln_class="secret_exposure",
                metadata={"language": item.language, "line": hit.line,
                          "source_path": item.path}))
            break
    return findings
