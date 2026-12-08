"""Target Intelligence Graph backed by SQLite (stdlib only)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Finding

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    props TEXT NOT NULL DEFAULT '{}',
    UNIQUE(kind, key)
);
CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY,
    src INTEGER NOT NULL REFERENCES nodes(id),
    dst INTEGER NOT NULL REFERENCES nodes(id),
    kind TEXT NOT NULL,
    props TEXT NOT NULL DEFAULT '{}',
    UNIQUE(src, dst, kind)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cwe TEXT NOT NULL,
    component TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.5,
    evidence TEXT NOT NULL DEFAULT '',
    poc_evidence TEXT NOT NULL DEFAULT '',
    poc_steps TEXT NOT NULL DEFAULT '[]',
    detector TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unvalidated',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class TIG:
    """Persistent property graph + findings store + audit log."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "TIG":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- graph -----------------------------------------------------------
    def add_node(self, kind: str, key: str, props: dict[str, Any] | None = None) -> int:
        cur = self.conn.execute(
            "INSERT INTO nodes(kind, key, props) VALUES(?,?,?) "
            "ON CONFLICT(kind, key) DO UPDATE SET props=excluded.props RETURNING id",
            (kind, key, json.dumps(props or {})),
        )
        node_id = int(cur.fetchone()[0])
        self.conn.commit()
        return node_id

    def get_node(self, kind: str, key: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM nodes WHERE kind=? AND key=?", (kind, key)
        ).fetchone()
        return self._node_dict(row) if row else None

    def list_nodes(self, kind: str | None = None) -> list[dict[str, Any]]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM nodes WHERE kind=? ORDER BY id", (kind,)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM nodes ORDER BY id").fetchall()
        return [self._node_dict(r) for r in rows]

    @staticmethod
    def _node_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {"id": row["id"], "kind": row["kind"], "key": row["key"],
                "props": json.loads(row["props"])}

    def add_edge(self, src_id: int, dst_id: int, kind: str,
                 props: dict[str, Any] | None = None) -> int:
        cur = self.conn.execute(
            "INSERT INTO edges(src, dst, kind, props) VALUES(?,?,?,?) "
            "ON CONFLICT(src, dst, kind) DO UPDATE SET props=excluded.props RETURNING id",
            (src_id, dst_id, kind, json.dumps(props or {})),
        )
        edge_id = int(cur.fetchone()[0])
        self.conn.commit()
        return edge_id

    def neighbors(self, node_id: int, kind: str | None = None) -> list[dict[str, Any]]:
        sql = ("SELECT n.* FROM edges e JOIN nodes n ON n.id = e.dst "
               "WHERE e.src = ?")
        params: list[Any] = [node_id]
        if kind:
            sql += " AND e.kind = ?"
            params.append(kind)
        rows = self.conn.execute(sql + " ORDER BY n.id", params).fetchall()
        return [self._node_dict(r) for r in rows]

    # -- findings ----------------------------------------------------------
    def add_finding(self, finding: Finding) -> int:
        cur = self.conn.execute(
            "INSERT INTO findings(title, severity, cwe, component, root_cause,"
            " description, impact, remediation, confidence, evidence,"
            " poc_evidence, poc_steps, detector, status, created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (finding.title, finding.severity, finding.cwe, finding.component,
             finding.root_cause, finding.description, finding.impact,
             finding.remediation, finding.confidence, finding.evidence,
             finding.poc_evidence, json.dumps(finding.poc_steps),
             finding.detector, finding.status, _now()),
        )
        self.conn.commit()
        finding.id = int(cur.lastrowid)
        return finding.id

    def get_finding(self, finding_id: int) -> Finding | None:
        row = self.conn.execute(
            "SELECT * FROM findings WHERE id=?", (finding_id,)
        ).fetchone()
        return self._finding(row) if row else None

    def list_findings(self, status: str | None = None) -> list[Finding]:
        if status:
            rows = self.conn.execute(
                "SELECT * FROM findings WHERE status=? ORDER BY id", (status,)
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM findings ORDER BY id").fetchall()
        return [self._finding(r) for r in rows]

    def set_finding_status(self, finding_id: int, status: str) -> None:
        self.conn.execute(
            "UPDATE findings SET status=? WHERE id=?", (status, finding_id))
        self.conn.commit()

    @staticmethod
    def _finding(row: sqlite3.Row) -> Finding:
        return Finding(
            id=row["id"], title=row["title"], severity=row["severity"],
            cwe=row["cwe"], component=row["component"],
            root_cause=row["root_cause"], description=row["description"],
            impact=row["impact"], remediation=row["remediation"],
            confidence=row["confidence"], evidence=row["evidence"],
            poc_evidence=row["poc_evidence"],
            poc_steps=json.loads(row["poc_steps"]),
            detector=row["detector"], status=row["status"],
        )

    # -- audit -------------------------------------------------------------
    def audit(self, actor: str, action: str, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO audit_log(ts, actor, action, detail) VALUES(?,?,?,?)",
            (_now(), actor, action, detail),
        )
        self.conn.commit()

    def audit_entries(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM audit_log ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def export(self) -> dict[str, Any]:
        edges = self.conn.execute("SELECT * FROM edges ORDER BY id").fetchall()
        return {
            "nodes": self.list_nodes(),
            "edges": [
                {"id": e["id"], "src": e["src"], "dst": e["dst"],
                 "kind": e["kind"], "props": json.loads(e["props"])}
                for e in edges
            ],
            "findings": [f.to_dict() for f in self.list_findings()],
            "audit_log": self.audit_entries(),
        }
