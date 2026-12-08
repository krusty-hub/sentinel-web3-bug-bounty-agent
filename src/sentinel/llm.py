"""LLM reasoning layer with real HTTP clients.

Backends: Anthropic Claude, OpenAI, and local Ollama. Requests go
through an injectable transport callable
    transport(url, headers, body_dict) -> (status_code, response_dict)
so tests can mock the network while production uses urllib. A
missing API key returns an honest "unavailable" result; this module
never fabricates a model answer.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from .models import Finding

Transport = Callable[[str, dict[str, str], dict[str, Any]],
                     tuple[int, dict[str, Any]]]

_BACKENDS = ("claude", "openai", "ollama")
_DEFAULT_MODELS = {
    "claude": "claude-sonnet-4-5",
    "openai": "gpt-4o-mini",
    "ollama": "llama3.1",
}
_ENDPOINTS = {
    "claude": "https://api.anthropic.com/v1/messages",
    "openai": "https://api.openai.com/v1/chat/completions",
}


def _float_env(env: dict[str, str], name: str, default: float) -> float:
    try:
        return float(env.get(name, "") or default)
    except ValueError:
        return default


@dataclass
class LLMConfig:
    backend: str = "claude"
    model: str = ""
    anthropic_api_key: str = ""
    openai_api_key: str = ""
    ollama_host: str = "http://localhost:11434"
    max_tokens: int = 4096
    temperature: float = 0.2
    input_cost_per_1k: float = 0.0
    output_cost_per_1k: float = 0.0
    timeout: float = 120.0

    def __post_init__(self) -> None:
        self.backend = self.backend.lower()
        if self.backend not in _BACKENDS:
            raise ValueError(
                f"unknown LLM backend {self.backend!r}; choose from "
                f"{_BACKENDS}")
        if not self.model:
            self.model = _DEFAULT_MODELS[self.backend]
        self.ollama_host = self.ollama_host.rstrip("/")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "LLMConfig":
        env = dict(os.environ if env is None else env)
        backend = env.get("SENTINEL_LLM_BACKEND", "claude").lower()
        model = (
            env.get("SENTINEL_LLM_MODEL")
            or env.get(f"SENTINEL_{backend.upper()}_MODEL")
            or env.get("ANTHROPIC_MODEL" if backend == "claude"
                       else "OPENAI_MODEL" if backend == "openai"
                       else "OLLAMA_MODEL")
            or ""
        )
        return cls(
            backend=backend,
            model=model,
            anthropic_api_key=env.get("ANTHROPIC_API_KEY", ""),
            openai_api_key=env.get("OPENAI_API_KEY", ""),
            ollama_host=env.get("OLLAMA_HOST", "http://localhost:11434"),
            max_tokens=int(_float_env(env, "SENTINEL_LLM_MAX_TOKENS", 4096)),
            temperature=_float_env(env, "SENTINEL_LLM_TEMPERATURE", 0.2),
            input_cost_per_1k=_float_env(
                env, "SENTINEL_LLM_INPUT_COST_PER_1K", 0.0),
            output_cost_per_1k=_float_env(
                env, "SENTINEL_LLM_OUTPUT_COST_PER_1K", 0.0),
            timeout=_float_env(env, "SENTINEL_LLM_TIMEOUT", 120.0),
        )

    @property
    def api_key(self) -> str:
        if self.backend == "claude":
            return self.anthropic_api_key
        if self.backend == "openai":
            return self.openai_api_key
        return ""

    @property
    def available(self) -> bool:
        return self.backend == "ollama" or bool(self.api_key)


def _urllib_transport(timeout: float) -> Transport:
    def transport(url: str, headers: dict[str, str],
                  body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {"error": raw}
    return transport


class LLMClient:
    def __init__(self, config: LLMConfig | None = None,
                 transport: Transport | None = None) -> None:
        self.config = config or LLMConfig.from_env()
        self.transport = transport or _urllib_transport(self.config.timeout)

    def _request(self, system: str, user: str
                 ) -> tuple[str, dict[str, str], dict[str, Any]]:
        cfg = self.config
        if cfg.backend == "claude":
            return (
                _ENDPOINTS["claude"],
                {"x-api-key": cfg.anthropic_api_key,
                 "anthropic-version": "2023-06-01"},
                {"model": cfg.model, "max_tokens": cfg.max_tokens,
                 "temperature": cfg.temperature, "system": system,
                 "messages": [{"role": "user", "content": user}]},
            )
        if cfg.backend == "openai":
            return (
                _ENDPOINTS["openai"],
                {"Authorization": f"Bearer {cfg.openai_api_key}"},
                {"model": cfg.model, "max_tokens": cfg.max_tokens,
                 "temperature": cfg.temperature,
                 "messages": [{"role": "system", "content": system},
                              {"role": "user", "content": user}]},
            )
        return (
            f"{cfg.ollama_host}/api/chat",
            {},
            {"model": cfg.model, "stream": False,
             "options": {"temperature": cfg.temperature,
                         "num_predict": cfg.max_tokens},
             "messages": [{"role": "system", "content": system},
                          {"role": "user", "content": user}]},
        )

    def _parse(self, data: dict[str, Any]) -> tuple[str, int, int]:
        cfg = self.config
        if cfg.backend == "claude":
            blocks = data.get("content") or []
            text = "".join(
                str(b.get("text", "")) for b in blocks
                if isinstance(b, dict) and b.get("type") == "text")
            usage = data.get("usage") or {}
            return (text, int(usage.get("input_tokens", 0) or 0),
                    int(usage.get("output_tokens", 0) or 0))
        if cfg.backend == "openai":
            choices = data.get("choices") or []
            text = ""
            if choices:
                text = str((choices[0].get("message") or {})
                           .get("content", ""))
            usage = data.get("usage") or {}
            return (text, int(usage.get("prompt_tokens", 0) or 0),
                    int(usage.get("completion_tokens", 0) or 0))
        message = data.get("message") or {}
        return (str(message.get("content", "")),
                int(data.get("prompt_eval_count", 0) or 0),
                int(data.get("eval_count", 0) or 0))

    def complete(self, system: str, user: str) -> dict[str, Any]:
        """Run one completion. Returns text, token counts, and cost.

        Missing key: {"status": "unavailable", "text": "", ...}.
        HTTP or transport failure: {"status": "error", ...}.
        """
        cfg = self.config
        base = {"text": "", "input_tokens": 0, "output_tokens": 0,
                "cost_usd": 0.0, "backend": cfg.backend,
                "model": cfg.model}
        if not cfg.available:
            key_name = ("ANTHROPIC_API_KEY" if cfg.backend == "claude"
                        else "OPENAI_API_KEY")
            return {**base, "status": "unavailable",
                    "detail": f"{key_name} is not set; no LLM call was "
                              "made and no answer was fabricated."}
        url, headers, body = self._request(system, user)
        try:
            status, data = self.transport(url, headers, body)
        except Exception as exc:  # transport boundary: report, do not raise
            return {**base, "status": "error",
                    "detail": f"LLM transport failed: {exc}"}
        if status != 200 or not isinstance(data, dict):
            detail = ""
            if isinstance(data, dict):
                error = data.get("error")
                detail = (str(error.get("message", error))
                          if isinstance(error, dict) else str(error or ""))
            return {**base, "status": "error",
                    "detail": f"LLM backend returned HTTP {status}: "
                              f"{detail}"[:500]}
        text, input_tokens, output_tokens = self._parse(data)
        cost = (input_tokens / 1000.0 * cfg.input_cost_per_1k
                + output_tokens / 1000.0 * cfg.output_cost_per_1k)
        return {"status": "ok", "text": text,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cost_usd": round(cost, 6),
                "backend": cfg.backend, "model": cfg.model,
                "detail": ""}


def build_reasoning_prompt(intelligence_sheet: dict[str, Any],
                           contract_summary: Any,
                           knowledge_pack: str = "") -> dict[str, str]:
    """Structured system/user prompt for LLM bug-hunt reasoning."""
    if not isinstance(contract_summary, str):
        contract_summary = json.dumps(contract_summary, indent=2,
                                      default=str)
    system = (
        "You are the reasoning layer of SENTINEL, a Web3 bug bounty "
        "hunter. Analyze only the evidence provided. Do not invent "
        "contracts, functions, or state that is not in the contract "
        "model summary. Every hypothesis must name the exact component, "
        "root cause, and a concrete attacker path from an unprivileged "
        "account. Prefer a short list of high-confidence findings over "
        "speculation. Respond with a JSON array only, no prose, where "
        "each element has keys: title, severity (critical, high, "
        "medium, low, informational), cwe, component, root_cause, "
        "impact, remediation, confidence (0 to 1), evidence, poc_steps "
        "(array of strings). Return [] if nothing is supported by the "
        "evidence."
    )
    user = "\n\n".join([
        "## Intelligence sheet\n"
        + json.dumps(intelligence_sheet, indent=2, default=str),
        "## Contract model summary\n" + contract_summary,
        "## Knowledge pack\n" + (knowledge_pack or "(none provided)"),
        "## Task\nCross-reference the intelligence sheet, contract "
        "model, and knowledge pack. Check access control, reentrancy, "
        "oracle and pricing trust, signature verification, upgrade "
        "paths, and accounting invariants. Output the JSON array "
        "described in the system prompt.",
    ])
    return {"system": system, "user": user}


_SEVERITY_ALIASES = {"info": "informational", "crit": "critical"}


def _extract_json_array(text: str) -> list[Any]:
    fenced = re.search(r"```(?:json)?\s*(\[.*?\])\s*```", text, re.DOTALL)
    candidates = []
    if fenced:
        candidates.append(fenced.group(1))
    start = text.find("[")
    if start >= 0:
        depth = 0
        in_str = False
        escaped = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    candidates.append(text[start:i + 1])
                    break
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(parsed, list):
            return parsed
    return []


def parse_llm_findings(text: str) -> list[Finding]:
    """Extract and validate a JSON array of findings from LLM output.

    Tolerant of code fences and surrounding prose. Entries missing a
    title or root cause, or with an unknown severity, are skipped.
    """
    findings: list[Finding] = []
    for entry in _extract_json_array(text or ""):
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title", "")).strip()
        root = str(entry.get("root_cause") or
                   entry.get("rootCause") or "").strip()
        severity = str(entry.get("severity", "")).strip().lower()
        severity = _SEVERITY_ALIASES.get(severity, severity)
        if not title or not root:
            continue
        try:
            confidence = float(entry.get("confidence", 0.5))
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = min(1.0, max(0.0, confidence))
        steps = entry.get("poc_steps") or []
        if isinstance(steps, str):
            steps = [steps]
        try:
            findings.append(Finding(
                title=title,
                severity=severity,
                cwe=str(entry.get("cwe") or "CWE-710"),
                component=str(entry.get("component") or "unknown"),
                root_cause=root,
                description=str(entry.get("description") or root),
                impact=str(entry.get("impact") or ""),
                remediation=str(entry.get("remediation") or ""),
                confidence=confidence,
                evidence=str(entry.get("evidence") or ""),
                poc_steps=[str(s) for s in steps],
                detector="llm-reasoning",
            ))
        except ValueError:
            continue
    return findings


@dataclass
class CostTracker:
    """Per-phase LLM token and cost accounting with a budget cap."""

    budget_cap_usd: float | None = None
    entries: list[dict[str, Any]] = field(default_factory=list)

    def record(self, phase: str, backend: str, input_tokens: int,
               output_tokens: int, cost_usd: float) -> dict[str, Any]:
        entry = {
            "phase": phase,
            "backend": backend,
            "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens),
            "cost_usd": round(float(cost_usd), 6),
        }
        self.entries.append(entry)
        return entry

    def record_result(self, phase: str, result: dict[str, Any]
                      ) -> dict[str, Any]:
        return self.record(
            phase, str(result.get("backend", "")),
            int(result.get("input_tokens", 0) or 0),
            int(result.get("output_tokens", 0) or 0),
            float(result.get("cost_usd", 0.0) or 0.0))

    @property
    def total_cost(self) -> float:
        return round(sum(e["cost_usd"] for e in self.entries), 6)

    @property
    def total_input_tokens(self) -> int:
        return sum(e["input_tokens"] for e in self.entries)

    @property
    def total_output_tokens(self) -> int:
        return sum(e["output_tokens"] for e in self.entries)

    def totals(self) -> dict[str, Any]:
        by_phase: dict[str, dict[str, Any]] = {}
        for entry in self.entries:
            bucket = by_phase.setdefault(entry["phase"], {
                "calls": 0, "input_tokens": 0, "output_tokens": 0,
                "cost_usd": 0.0})
            bucket["calls"] += 1
            bucket["input_tokens"] += entry["input_tokens"]
            bucket["output_tokens"] += entry["output_tokens"]
            bucket["cost_usd"] = round(
                bucket["cost_usd"] + entry["cost_usd"], 6)
        return {
            "by_phase": by_phase,
            "total_cost_usd": self.total_cost,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "budget_cap_usd": self.budget_cap_usd,
            "within_budget": self.within_budget(),
            "remaining_usd": self.remaining(),
        }

    def remaining(self) -> float | None:
        if self.budget_cap_usd is None:
            return None
        return round(self.budget_cap_usd - self.total_cost, 6)

    def within_budget(self) -> bool:
        return self.budget_cap_usd is None or \
            self.total_cost <= self.budget_cap_usd

    def check_budget(self, projected_cost_usd: float = 0.0) -> dict[str, Any]:
        projected = round(self.total_cost + projected_cost_usd, 6)
        allowed = self.budget_cap_usd is None or \
            projected <= self.budget_cap_usd
        return {
            "allowed": allowed,
            "spent_usd": self.total_cost,
            "projected_usd": projected,
            "budget_cap_usd": self.budget_cap_usd,
            "remaining_usd": self.remaining(),
            "detail": "" if allowed else
                      "projected LLM spend exceeds the budget cap",
        }
