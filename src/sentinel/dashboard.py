"""Terminal dashboard: phase, tasks, findings, costs, review queue."""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from .tig import TIG


def status_snapshot(tig: TIG) -> dict[str, Any]:
    findings = tig.list_findings()
    return {
        "phase": tig.kv_get("phase", "unknown"),
        "tasks": tig.list_tasks(),
        "findings_total": len(findings),
        "findings_by_severity": dict(Counter(f.severity for f in findings)),
        "findings_by_status": dict(Counter(f.status for f in findings)),
        "human_review_pending": len(tig.list_review()),
        "costs": tig.cost_summary(),
        "audit_entries": len(tig.audit_entries()),
        "nodes": len(tig.list_nodes()),
    }


def render_dashboard(tig: TIG) -> str:
    snap = status_snapshot(tig)
    lines = [
        "SENTINEL dashboard",
        f"Phase: {snap['phase']}  Nodes: {snap['nodes']}  "
        f"Audit entries: {snap['audit_entries']}",
        f"Findings: {snap['findings_total']}  "
        f"by severity {snap['findings_by_severity']}  "
        f"by status {snap['findings_by_status']}",
        f"Human review pending: {snap['human_review_pending']}  "
        f"Cost so far: ${snap['costs']['total_usd']:.4f}",
        "Tasks:",
    ]
    for task in snap["tasks"]:
        lines.append(f"  [{task['status']}] {task['phase']}/{task['agent']}: "
                     f"{task['title']}")
    findings = tig.list_findings()
    if findings:
        lines.append("Findings:")
        for f in findings:
            lines.append(f"  #{f.id} [{f.severity}/{f.status}] {f.title}")
    return "\n".join(lines)


def watch(tig: TIG, interval: float = 2.0, iterations: int | None = None) -> None:
    count = 0
    while iterations is None or count < iterations:
        print("\033[2J\033[H" + render_dashboard(tig), flush=True)
        count += 1
        if iterations is None or count < iterations:
            time.sleep(interval)
