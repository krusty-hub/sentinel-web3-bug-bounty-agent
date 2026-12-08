"""Duplicate detection via normalized root-cause similarity."""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from .models import Finding
from .tig import TIG

_STOPWORDS = {
    "the", "a", "an", "in", "on", "of", "to", "is", "are", "can", "be",
    "by", "with", "without", "this", "that", "it", "its", "or", "and",
    "for", "from", "as", "at", "so", "if", "when", "which",
}


def normalize(text: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9]+", text.lower())
    return {t for t in tokens if t not in _STOPWORDS and len(t) > 2}


def similarity(a: Finding, b: Finding) -> float:
    """0..1 root-cause similarity; same CWE/component add small boosts."""
    ta, tb = normalize(a.root_cause), normalize(b.root_cause)
    if not ta or not tb:
        jaccard = 0.0
    else:
        jaccard = len(ta & tb) / len(ta | tb)
    ratio = SequenceMatcher(None, a.root_cause.lower(),
                            b.root_cause.lower()).ratio()
    score = 0.6 * jaccard + 0.4 * ratio
    if a.cwe == b.cwe:
        score += 0.05
    if a.component.split(":")[0] == b.component.split(":")[0]:
        score += 0.05
    elif a.component and b.component:
        # Same generic detector text at different locations is a distinct
        # instance, not a duplicate. Identical evidence still matches.
        if not a.evidence or a.evidence != b.evidence:
            score *= 0.6
    return min(score, 1.0)


def find_duplicates(candidate: Finding, tig: TIG,
                    threshold: float = 0.65) -> list[tuple[Finding, float]]:
    results = []
    for existing in tig.list_findings():
        if candidate.id is not None and existing.id == candidate.id:
            continue
        score = similarity(candidate, existing)
        if score >= threshold:
            results.append((existing, round(score, 4)))
    return sorted(results, key=lambda pair: pair[1], reverse=True)


def known_issue_match(candidate: Finding, known_issues: list[str],
                      threshold: float = 0.45) -> tuple[str, float] | None:
    """Match a candidate against operator supplied prior report titles.

    Prior titles are short, so token overlap is scored against the shorter
    side. This is an exclusion filter, not proof of duplication.
    """
    cand = normalize(candidate.title + " " + candidate.root_cause + " " +
                     candidate.vuln_class.replace("_", " "))
    best: tuple[str, float] | None = None
    for issue in known_issues:
        tokens = normalize(issue)
        if not tokens or not cand:
            continue
        score = len(tokens & cand) / min(len(tokens), len(cand))
        if best is None or score > best[1]:
            best = (issue, round(score, 4))
    if best and best[1] >= threshold:
        return best
    return None
