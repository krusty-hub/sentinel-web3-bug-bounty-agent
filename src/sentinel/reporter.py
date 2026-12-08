"""Markdown report generation with platform heading variants.

The reporter refuses to render a finding that has not passed the validator
gate as reportable, unless the caller explicitly requests a draft.
"""

from __future__ import annotations

from .models import Finding
from .validator import validate

_PLATFORMS = {
    "generic": {
        "summary": "Summary", "detail": "Vulnerability Detail",
        "impact": "Impact", "poc": "Proof of Concept",
        "fix": "Recommended Fix",
    },
    "immunefi": {
        "summary": "Summary", "detail": "Vulnerability Details",
        "impact": "Impact", "poc": "Proof of Concept",
        "fix": "Recommended Mitigation",
    },
    "hackenproof": {
        "summary": "Summary", "detail": "Vulnerability Description",
        "impact": "Impact", "poc": "Proof of Concept (PoC)",
        "fix": "Recommended Fix",
    },
    "sherlock": {
        "summary": "Summary", "detail": "Vulnerability Detail",
        "impact": "Impact", "poc": "Proof of Concept",
        "fix": "Recommended Fix",
    },
    "hackerone": {
        "summary": "Summary", "detail": "Vulnerability Details",
        "impact": "Impact", "poc": "Steps To Reproduce",
        "fix": "Remediation",
    },
}

PLATFORMS = tuple(_PLATFORMS)


def generate_report(finding: Finding, platform: str = "generic",
                    allow_draft: bool = False) -> str:
    platform = platform.lower()
    if platform not in _PLATFORMS:
        raise ValueError(f"unknown platform {platform!r}; choose from {PLATFORMS}")
    decision = validate(finding)
    if not decision.reportable and not allow_draft:
        raise ValueError(
            "finding is not reportable: " + "; ".join(decision.reasons)
        )
    h = _PLATFORMS[platform]
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(finding.poc_steps, 1))
    draft_banner = ""
    if not decision.reportable:
        draft_banner = (
            "> DRAFT - not validated for submission: "
            + "; ".join(decision.reasons) + "\n\n"
        )
    return f"""# {finding.title}

{draft_banner}| Field | Value |
| --- | --- |
| Severity | {finding.severity.capitalize()} |
| CWE | {finding.cwe} |
| Component | {finding.component} |
| Confidence | {finding.confidence:.2f} |
| Platform | {platform} |

## {h['summary']}

{finding.description or finding.root_cause}

## {h['detail']}

**Root cause:** {finding.root_cause}

**Evidence:** {finding.evidence or 'See proof of concept.'}

## {h['impact']}

{finding.impact or 'Impact not quantified.'}

## {h['poc']}

{steps}

{finding.poc_evidence}

## {h['fix']}

{finding.remediation or 'No remediation recorded.'}

## Supporting Evidence

- Component: {finding.component}
- Detector: {finding.detector or 'manual'}
- Confidence: {finding.confidence:.2f}
- Impact quantified: {finding.impact_usd if finding.impact_usd is not None else 'not quantified'} USD
- Platform severity: {finding.platform_severity or finding.severity}
- Evidence: {finding.evidence or 'See proof of concept.'}
"""
