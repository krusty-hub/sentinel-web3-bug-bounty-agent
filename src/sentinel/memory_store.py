"""Persistent finding memory with local, dependency free embeddings.

Two embedders are provided:

- HashingEmbedder: token hashing TF vectors, L2 normalised. No training
  data needed, deterministic across runs and machines.
- TfidfEmbedder: classic TF-IDF fitted on a corpus, for when a stable
  vocabulary is available.

MemoryStore keeps remembered findings, protocol fingerprints, known false
positives and a computed bounty yield index in SQLite. It is the long term
memory that lets a new target inherit hypotheses from similar protocols
that were hunted before.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_+\-]*")
_STOPWORDS = {
    "the", "a", "an", "in", "on", "of", "to", "is", "are", "can", "be",
    "by", "with", "without", "this", "that", "it", "its", "or", "and",
    "for", "from", "as", "at", "so", "if", "when", "which", "into",
    "via", "per", "not", "no", "an", "any", "all",
}


def tokenize(text: str) -> list[str]:
    """Lowercase word tokens, stopwords and single characters removed."""
    return [
        t for t in _TOKEN_RE.findall(str(text).lower())
        if t not in _STOPWORDS and len(t) > 1
    ]


def _normalize(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vector))
    if norm == 0.0:
        return vector
    return [v / norm for v in vector]


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    """Cosine similarity of two vectors; 0.0 when either is empty/zero."""
    if not a or not b:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class HashingEmbedder:
    """Token hashing TF embedder.

    Each token (and each adjacent token bigram, at half weight) is hashed
    into one of ``dim`` buckets. Term frequency uses sublinear scaling
    (1 + log tf) so repeated words do not dominate. The result is L2
    normalised, so cosine similarity is a plain dot product.
    """

    def __init__(self, dim: int = 256) -> None:
        if dim < 8:
            raise ValueError("dim must be at least 8")
        self.dim = int(dim)

    def _bucket(self, token: str) -> int:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        return int.from_bytes(digest[:8], "big") % self.dim

    def embed(self, text: str) -> list[float]:
        tokens = tokenize(text)
        counts: Counter[str] = Counter(tokens)
        vector = [0.0] * self.dim
        for token, count in counts.items():
            vector[self._bucket(token)] += 1.0 + math.log(count)
        for first, second in zip(tokens, tokens[1:]):
            vector[self._bucket(first + " " + second)] += 0.5
        return _normalize(vector)

    def embed_many(self, texts: Iterable[str]) -> list[list[float]]:
        return [self.embed(t) for t in texts]

    __call__ = embed


class TfidfEmbedder:
    """TF-IDF embedder fitted on a corpus.

    ``fit`` learns the vocabulary and inverse document frequencies;
    ``transform`` maps any text onto that vocabulary as an L2 normalised
    vector. Unknown tokens are ignored.
    """

    def __init__(self, max_features: int | None = None) -> None:
        self.max_features = max_features
        self.vocabulary_: dict[str, int] = {}
        self.idf_: list[float] = []

    def fit(self, corpus: Iterable[str]) -> "TfidfEmbedder":
        docs = [tokenize(text) for text in corpus]
        if not docs:
            raise ValueError("cannot fit TF-IDF on an empty corpus")
        doc_freq: Counter[str] = Counter()
        for doc in docs:
            doc_freq.update(set(doc))
        terms = sorted(doc_freq, key=lambda t: (-doc_freq[t], t))
        if self.max_features is not None:
            terms = terms[: self.max_features]
        terms.sort()
        n_docs = len(docs)
        self.vocabulary_ = {term: i for i, term in enumerate(terms)}
        self.idf_ = [
            math.log((1 + n_docs) / (1 + doc_freq[term])) + 1.0
            for term in terms
        ]
        return self

    def transform(self, text: str) -> list[float]:
        if not self.vocabulary_:
            raise ValueError("TfidfEmbedder is not fitted yet")
        counts = Counter(
            t for t in tokenize(text) if t in self.vocabulary_
        )
        vector = [0.0] * len(self.vocabulary_)
        for token, count in counts.items():
            idx = self.vocabulary_[token]
            vector[idx] = (1.0 + math.log(count)) * self.idf_[idx]
        return _normalize(vector)

    def fit_transform(self, corpus: Iterable[str]) -> list[list[float]]:
        texts = list(corpus)
        self.fit(texts)
        return [self.transform(t) for t in texts]

    # Same interface as HashingEmbedder once fitted.
    def embed(self, text: str) -> list[float]:
        return self.transform(text)

    __call__ = embed


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings_memory (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    root_cause TEXT NOT NULL DEFAULT '',
    vuln_class TEXT NOT NULL DEFAULT 'generic',
    protocol_type TEXT NOT NULL DEFAULT 'generic',
    severity TEXT NOT NULL DEFAULT 'medium',
    platform TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'unknown',
    bounty_usd REAL NOT NULL DEFAULT 0,
    embedding TEXT NOT NULL DEFAULT '[]',
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY,
    protocol_type TEXT NOT NULL,
    pattern TEXT NOT NULL DEFAULT '{}',
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS false_positives (
    id INTEGER PRIMARY KEY,
    pattern TEXT NOT NULL,
    detector TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS yield_index AS
    SELECT vuln_class, platform,
           COUNT(*) AS findings,
           SUM(CASE WHEN bounty_usd > 0 THEN 1 ELSE 0 END) AS paid,
           COALESCE(SUM(bounty_usd), 0) AS total_usd,
           COALESCE(AVG(bounty_usd), 0) AS avg_usd
    FROM findings_memory
    GROUP BY vuln_class, platform;
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_dict(finding: Any) -> dict[str, Any]:
    if isinstance(finding, dict):
        return dict(finding)
    to_dict = getattr(finding, "to_dict", None)
    if callable(to_dict):
        return dict(to_dict())
    raise TypeError("finding must be a dict or expose to_dict()")


def _finding_text(data: dict[str, Any]) -> str:
    parts = [
        str(data.get("title", "")),
        str(data.get("root_cause", "")),
        str(data.get("vuln_class", "")),
        str(data.get("cwe", "")),
        str(data.get("component", "")),
        str(data.get("description", "")),
        str(data.get("impact", "")),
    ]
    return " ".join(p for p in parts if p)


def _flatten_text(value: Any) -> str:
    """Flatten a nested sheet/pattern structure into searchable text."""
    if isinstance(value, dict):
        return " ".join(
            f"{k} {_flatten_text(v)}" for k, v in value.items()
        )
    if isinstance(value, (list, tuple, set)):
        return " ".join(_flatten_text(v) for v in value)
    return str(value)


class MemoryStore:
    """SQLite backed long term memory for findings and fingerprints."""

    def __init__(self, path: str | Path = ":memory:",
                 embedder: Any | None = None) -> None:
        self.path = str(path)
        self.embedder = embedder or HashingEmbedder()
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "MemoryStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- findings ---------------------------------------------------------
    def remember_finding(self, finding: Any,
                         protocol_type: str = "generic",
                         outcome: str = "unknown",
                         bounty_usd: float = 0.0) -> int:
        """Store a finding dict (or Finding) and return its memory id."""
        data = _as_dict(finding)
        title = str(data.get("title", "")).strip()
        if not title:
            raise ValueError("remembered finding requires a title")
        vuln_class = str(
            data.get("vuln_class") or data.get("cwe")
            or data.get("detector") or "generic"
        ).lower()
        embedding = self.embedder.embed(_finding_text(data))
        cur = self.conn.execute(
            "INSERT INTO findings_memory(title, root_cause, vuln_class,"
            " protocol_type, severity, platform, outcome, bounty_usd,"
            " embedding, created) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                title,
                str(data.get("root_cause", "")),
                vuln_class,
                str(protocol_type or data.get("protocol_type")
                    or "generic").lower(),
                str(data.get("severity", "medium")).lower(),
                str(data.get("platform", "")).lower(),
                str(outcome).lower(),
                float(bounty_usd or 0.0),
                json.dumps(embedding),
                _now(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def _all_findings(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM findings_memory ORDER BY id"
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["embedding"] = json.loads(item["embedding"] or "[]")
            out.append(item)
        return out

    @staticmethod
    def _public(item: dict[str, Any], score: float) -> dict[str, Any]:
        result = {k: v for k, v in item.items() if k != "embedding"}
        result["score"] = round(score, 4)
        result["similarity"] = round(score, 4)
        return result

    def search_similar(self, text: str, k: int = 5,
                       min_score: float = 0.0) -> list[dict[str, Any]]:
        """Rank remembered findings by embedding similarity to ``text``."""
        query = self.embedder.embed(str(text))
        scored = []
        for item in self._all_findings():
            score = cosine_similarity(query, item["embedding"])
            if score > min_score:
                scored.append(self._public(item, score))
        scored.sort(key=lambda r: r["score"], reverse=True)
        return scored[: max(int(k), 0)]

    def dedupe_check(self, finding: Any, k: int = 5,
                     threshold: float = 0.65) -> list[dict[str, Any]]:
        """Nearest remembered findings to a candidate, flagged if likely dup.

        Every returned match carries ``similarity`` and
        ``likely_duplicate`` (similarity at or above ``threshold``). An
        empty list means memory holds nothing comparable.
        """
        data = _as_dict(finding)
        matches = self.search_similar(_finding_text(data), k=k)
        for match in matches:
            match["likely_duplicate"] = match["similarity"] >= threshold
        return matches

    # -- fingerprints and transfer -----------------------------------------
    def record_fingerprint(self, protocol_type: str,
                           pattern: dict[str, Any] | str) -> int:
        """Record a protocol fingerprint pattern (dict or free text)."""
        payload = pattern if isinstance(pattern, dict) else {"text": str(pattern)}
        cur = self.conn.execute(
            "INSERT INTO fingerprints(protocol_type, pattern, created)"
            " VALUES(?,?,?)",
            (str(protocol_type).lower(), json.dumps(payload), _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_fingerprints(
        self, protocol_type: str | None = None
    ) -> list[dict[str, Any]]:
        if protocol_type:
            rows = self.conn.execute(
                "SELECT * FROM fingerprints WHERE protocol_type=?"
                " ORDER BY id",
                (str(protocol_type).lower(),),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM fingerprints ORDER BY id").fetchall()
        return [
            {"id": r["id"], "protocol_type": r["protocol_type"],
             "pattern": json.loads(r["pattern"] or "{}"),
             "created": r["created"]}
            for r in rows
        ]

    def cross_protocol_hypotheses(
        self, protocol_type: str, sheet: dict[str, Any], k: int = 8
    ) -> list[dict[str, Any]]:
        """Transfer hypotheses from similar protocols to a new target.

        ``sheet`` describes the new target (features, functions,
        components, keywords, free text). Findings and fingerprints from
        other protocol types whose text resembles the sheet become
        hypotheses to test on this target, ranked by similarity. Paid
        outcomes rank slightly higher, since they proved exploitable and
        in scope somewhere before.
        """
        target = str(protocol_type).lower()
        query_text = _flatten_text(sheet or {})
        query = self.embedder.embed(query_text)
        sheet_tokens = set(tokenize(query_text))
        hypotheses: list[dict[str, Any]] = []
        seen: set[str] = set()

        for item in self._all_findings():
            if item["protocol_type"] == target:
                continue
            score = cosine_similarity(query, item["embedding"])
            if score <= 0.05:
                continue
            if item["outcome"] in ("paid", "accepted", "resolved"):
                score = min(score * 1.15, 1.0)
            key = (item["vuln_class"] + "|" + item["title"]).lower()
            if key in seen:
                continue
            seen.add(key)
            hypotheses.append({
                "title": f"Check for {item['vuln_class']}: {item['title']}",
                "vuln_class": item["vuln_class"],
                "source_protocol_type": item["protocol_type"],
                "target_protocol_type": target,
                "rationale": (
                    f"Similar {item['protocol_type']} finding "
                    f"({item['outcome']}, severity {item['severity']}) "
                    f"with root cause: {item['root_cause']}"
                ),
                "checks": [
                    "Locate the equivalent code path in this target",
                    "Confirm the root cause pattern is present or absent",
                    "Build a proof of concept on a fork or test account",
                ],
                "score": round(score, 4),
                "based_on": {"kind": "finding", "id": item["id"],
                             "title": item["title"]},
            })

        for fp in self.list_fingerprints():
            if fp["protocol_type"] == target:
                continue
            pattern = fp["pattern"]
            pattern_text = _flatten_text(pattern)
            overlap = sheet_tokens & set(tokenize(pattern_text))
            if not overlap:
                continue
            score = cosine_similarity(
                query, self.embedder.embed(pattern_text))
            if score <= 0.05:
                continue
            title = str(pattern.get("title") or pattern.get("hypothesis")
                        or pattern.get("text") or "fingerprint pattern")
            vuln_class = str(pattern.get("vuln_class", "generic")).lower()
            key = (vuln_class + "|" + title).lower()
            if key in seen:
                continue
            seen.add(key)
            checks = pattern.get("checks") or [
                "Compare this target against the fingerprint pattern",
                "Verify each shared feature for the known failure mode",
            ]
            hypotheses.append({
                "title": f"Check for {vuln_class}: {title}",
                "vuln_class": vuln_class,
                "source_protocol_type": fp["protocol_type"],
                "target_protocol_type": target,
                "rationale": (
                    f"Fingerprint from {fp['protocol_type']} shares "
                    f"features with this target: "
                    + ", ".join(sorted(overlap)[:8])
                ),
                "checks": list(checks),
                "score": round(score, 4),
                "based_on": {"kind": "fingerprint", "id": fp["id"],
                             "title": title},
            })

        hypotheses.sort(key=lambda h: h["score"], reverse=True)
        return hypotheses[: max(int(k), 0)]

    # -- false positives ----------------------------------------------------
    def record_false_positive(self, detector: str,
                              pattern: dict[str, Any] | str,
                              reason: str = "") -> int:
        text = pattern if isinstance(pattern, str) else _flatten_text(pattern)
        cur = self.conn.execute(
            "INSERT INTO false_positives(pattern, detector, reason, created)"
            " VALUES(?,?,?,?)",
            (str(text), str(detector), str(reason), _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def is_false_positive(self, detector: str,
                          pattern: dict[str, Any] | str) -> bool:
        """True when a known false positive matches detector and pattern.

        Matching is token based: the candidate counts as known when it
        shares at least 80 percent of the smaller token set with a stored
        pattern from the same detector (or a detector agnostic entry).
        """
        text = pattern if isinstance(pattern, str) else _flatten_text(pattern)
        candidate = set(tokenize(text))
        if not candidate:
            return False
        rows = self.conn.execute(
            "SELECT pattern, detector FROM false_positives").fetchall()
        for row in rows:
            if row["detector"] and detector and row["detector"] != detector:
                continue
            known = set(tokenize(row["pattern"]))
            if not known:
                continue
            overlap = len(candidate & known) / min(len(candidate), len(known))
            if overlap >= 0.8:
                return True
        return False

    def list_false_positives(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM false_positives ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    # -- yield and export ---------------------------------------------------
    def bounty_yield(self) -> dict[str, Any]:
        """Per vuln class and per platform totals from the yield index."""
        by_class: dict[str, dict[str, Any]] = {}
        by_platform: dict[str, dict[str, Any]] = {}
        total_usd = 0.0
        total_count = 0
        rows = self.conn.execute("SELECT * FROM yield_index").fetchall()
        for row in rows:
            for bucket, key in ((by_class, row["vuln_class"] or "generic"),
                                (by_platform, row["platform"] or "unknown")):
                entry = bucket.setdefault(key, {
                    "count": 0, "paid_count": 0,
                    "total_usd": 0.0, "avg_usd": 0.0,
                })
                entry["count"] += int(row["findings"])
                entry["paid_count"] += int(row["paid"])
                entry["total_usd"] += float(row["total_usd"])
            total_usd += float(row["total_usd"])
            total_count += int(row["findings"])
        for bucket in (by_class, by_platform):
            for entry in bucket.values():
                entry["total_usd"] = round(entry["total_usd"], 2)
                entry["avg_usd"] = (
                    round(entry["total_usd"] / entry["count"], 2)
                    if entry["count"] else 0.0
                )
        return {
            "by_vuln_class": by_class,
            "by_platform": by_platform,
            "total_usd": round(total_usd, 2),
            "count": total_count,
        }

    def export(self) -> dict[str, Any]:
        return {
            "findings": [
                {k: v for k, v in item.items() if k != "embedding"}
                for item in self._all_findings()
            ],
            "fingerprints": self.list_fingerprints(),
            "false_positives": self.list_false_positives(),
            "bounty_yield": self.bounty_yield(),
        }

    def export_json(self, path: str | Path | None = None) -> str:
        """Serialise the whole memory to JSON; also write it if path given."""
        text = json.dumps(self.export(), indent=2, sort_keys=True)
        if path is not None:
            Path(path).write_text(text, encoding="utf-8")
        return text
