"""Shared data models for SENTINEL."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "informational")


@dataclass
class Finding:
    title: str
    severity: str
    cwe: str
    component: str
    root_cause: str
    description: str = ""
    impact: str = ""
    remediation: str = ""
    confidence: float = 0.5
    evidence: str = ""
    poc_evidence: str = ""
    poc_steps: list[str] = field(default_factory=list)
    detector: str = ""
    status: str = "unvalidated"
    vuln_class: str = ""
    impact_usd: float | None = None
    platform_severity: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity!r}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if not self.title.strip() or not self.root_cause.strip():
            raise ValueError("finding requires a title and root cause")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


@dataclass
class Hypothesis:
    title: str
    protocol_type: str
    severity_score: float
    likelihood: float
    rationale: str
    checks: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        return round(self.severity_score * self.likelihood, 4)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["score"] = self.score
        return data
