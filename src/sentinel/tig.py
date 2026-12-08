"""Target Intelligence Graph backed by SQLite (stdlib only)."""

from __future__ import annotations

import json
import sqlite3
import threading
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
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY, phase TEXT NOT NULL, agent TEXT NOT NULL,
    title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
    detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS costs (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, phase TEXT NOT NULL,
    kind TEXT NOT NULL, amount REAL NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS human_review (
    id INTEGER PRIMARY KEY, finding_id INTEGER, reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY, value TEXT NOT NULL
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
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self._lock = threading.RLock()
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(findings)")}
        for col, ddl in (("vuln_class", "TEXT NOT NULL DEFAULT ''"),
                         ("impact_usd", "REAL"),
                         ("platform_severity", "TEXT NOT NULL DEFAULT ''"),
                         ("metadata", "TEXT NOT NULL DEFAULT '{}'")):
            if col not in cols:
                self.conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {ddl}")
        self.conn.commit()
        self._wrap_locked()

    def _wrap_locked(self) -> None:
        # Parallel hunters share one TIG; serialize all public operations.
        for name in ("add_node", "get_node", "list_nodes", "add_edge",
                     "neighbors", "add_finding", "get_finding",
                     "list_findings", "set_finding_status", "update_finding",
                     "audit", "audit_entries", "add_task", "set_task_status",
                     "list_tasks", "record_cost", "cost_summary",
                     "enqueue_review", "list_review", "resolve_review",
                     "kv_set", "kv_get", "export_graphml", "export"):
            original = getattr(self, name)
            def locked(*args, _orig=original, **kwargs):
                with self._lock:
                    return _orig(*args, **kwargs)
            setattr(self, name, locked)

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
            " poc_evidence, poc_steps, detector, status, created_at,"
            " vuln_class, impact_usd, platform_severity, metadata)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (finding.title, finding.severity, finding.cwe, finding.component,
             finding.root_cause, finding.description, finding.impact,
             finding.remediation, finding.confidence, finding.evidence,
             finding.poc_evidence, json.dumps(finding.poc_steps),
             finding.detector, finding.status, _now(), finding.vuln_class,
             finding.impact_usd, finding.platform_severity,
             json.dumps(finding.metadata)),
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
            vuln_class=row["vuln_class"] or "", impact_usd=row["impact_usd"],
            platform_severity=row["platform_severity"] or "",
            metadata=json.loads(row["metadata"] or "{}"),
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

    def update_finding(self, finding: Finding) -> None:
        if finding.id is None:
            raise ValueError("finding has no id")
        self.conn.execute(
            "UPDATE findings SET severity=?, confidence=?, evidence=?,"
            " poc_evidence=?, poc_steps=?, status=?, impact_usd=?,"
            " platform_severity=?, metadata=? WHERE id=?",
            (finding.severity, finding.confidence, finding.evidence,
             finding.poc_evidence, json.dumps(finding.poc_steps), finding.status,
             finding.impact_usd, finding.platform_severity,
             json.dumps(finding.metadata), finding.id))
        self.conn.commit()

    # -- tasks / costs / review / kv --------------------------------------
    def add_task(self, phase: str, agent: str, title: str, detail: str = "") -> int:
        cur = self.conn.execute(
            "INSERT INTO tasks(phase,agent,title,detail,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?)", (phase, agent, title, detail, _now(), _now()))
        self.conn.commit(); return int(cur.lastrowid)

    def set_task_status(self, task_id: int, status: str, detail: str = "") -> None:
        self.conn.execute("UPDATE tasks SET status=?, detail=?, updated_at=? WHERE id=?",
                          (status, detail, _now(), task_id)); self.conn.commit()

    def list_tasks(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM tasks ORDER BY id")]

    def record_cost(self, phase: str, kind: str, amount: float, detail: str = "") -> None:
        self.conn.execute("INSERT INTO costs(ts,phase,kind,amount,detail) VALUES(?,?,?,?,?)",
                          (_now(), phase, kind, float(amount), detail)); self.conn.commit()

    def cost_summary(self) -> dict[str, Any]:
        rows = self.conn.execute(
            "SELECT phase, kind, SUM(amount) AS total, COUNT(*) AS n FROM costs"
            " GROUP BY phase, kind ORDER BY phase, kind").fetchall()
        total = self.conn.execute("SELECT COALESCE(SUM(amount),0) FROM costs").fetchone()[0]
        return {"total_usd": round(float(total), 6),
                "by_phase_kind": [dict(r) for r in rows]}

    def enqueue_review(self, finding_id: int | None, reason: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO human_review(finding_id,reason,created_at) VALUES(?,?,?)",
            (finding_id, reason, _now())); self.conn.commit(); return int(cur.lastrowid)

    def list_review(self, status: str = "pending") -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM human_review WHERE status=? ORDER BY id", (status,))]

    def resolve_review(self, review_id: int, status: str = "approved") -> None:
        self.conn.execute("UPDATE human_review SET status=? WHERE id=?", (status, review_id))
        self.conn.commit()

    def kv_set(self, key: str, value: Any) -> None:
        self.conn.execute("INSERT INTO kv(key,value) VALUES(?,?)"
                          " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (key, json.dumps(value))); self.conn.commit()

    def kv_get(self, key: str, default: Any = None) -> Any:
        row = self.conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def export_graphml(self) -> str:
        from xml.sax.saxutils import escape, quoteattr
        nodes = self.list_nodes()
        edges = self.conn.execute("SELECT * FROM edges ORDER BY id").fetchall()
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
                 '<key id="kind" for="node" attr.name="kind" attr.type="string"/>',
                 '<key id="key" for="node" attr.name="key" attr.type="string"/>',
                 '<key id="ekind" for="edge" attr.name="kind" attr.type="string"/>',
                 '<graph id="tig" edgedefault="directed">']
        for n in nodes:
            lines.append(f'<node id="n{n["id"]}">'
                         f'<data key="kind">{escape(n["kind"])}</data>'
                         f'<data key="key">{escape(n["key"])}</data></node>')
        for e in edges:
            lines.append(f'<edge id="e{e["id"]}" source="n{e["src"]}" target="n{e["dst"]}">'
                         f'<data key="ekind">{escape(e["kind"])}</data></edge>')
        lines += ['</graph>', '</graphml>']
        return "\n".join(lines) + "\n"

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
            "tasks": self.list_tasks(),
            "costs": self.cost_summary(),
            "human_review": self.list_review(),
        }
