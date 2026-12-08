"""Validator gate: no PoC evidence, no report."""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import Finding

CONFIDENCE_THRESHOLD = 0.70


@dataclass
class GateDecision:
    status: str  # "ready" | "human_review" | "parked"
    reasons: list[str] = field(default_factory=list)

    @property
    def reportable(self) -> bool:
        return self.status == "ready"


def validate(finding: Finding,
             threshold: float = CONFIDENCE_THRESHOLD) -> GateDecision:
    reasons: list[str] = []
    if not finding.poc_evidence.strip():
        reasons.append("no reproducible PoC evidence attached")
        return GateDecision("parked", reasons)
    if not finding.poc_steps:
        reasons.append("no PoC steps recorded")
        return GateDecision("parked", reasons)
    if finding.confidence < threshold:
        reasons.append(
            f"confidence {finding.confidence:.2f} below threshold {threshold:.2f}"
        )
        return GateDecision("human_review", reasons)
    if finding.severity == "critical":
        reasons.append("critical severity requires human review before submission")
        return GateDecision("human_review", reasons)
    reasons.append("PoC evidence attached and confidence above threshold")
    return GateDecision("ready", reasons)
