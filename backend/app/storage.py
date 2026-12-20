"""SQLite scan history persistence and posture drift diffing."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.models import AnalysisReport, DriftResult, ScanRecord

DEFAULT_DB_PATH = os.environ.get(
    "IAMGRAPH_DB_PATH",
    str(Path(__file__).resolve().parent.parent / "iamgraph_scans.db"),
)


def _get_conn(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or DEFAULT_DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            scenario_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            attack_paths_count INTEGER NOT NULL,
            critical_paths_count INTEGER NOT NULL,
            crown_jewels_exposed INTEGER NOT NULL,
            mean_risk_score REAL NOT NULL,
            path_signatures TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def _path_signature(node_ids: list[str], techniques: list[str]) -> str:
    return f"{' -> '.join(node_ids)} [{', '.join(techniques)}]"


def save_scan(report: AnalysisReport, db_path: str | None = None) -> ScanRecord:
    """Persist an AnalysisReport snapshot to SQLite and return its ScanRecord."""
    scan_id = f"scan-{uuid.uuid4().hex[:10]}"
    created_at = datetime.now(UTC).isoformat()
    sigs = [_path_signature(p.node_ids, p.techniques) for p in report.attack_paths]

    with closing(_get_conn(db_path)) as conn:
        conn.execute(
            """
            INSERT INTO scans (
                id, scenario_id, scenario_name, created_at,
                attack_paths_count, critical_paths_count,
                crown_jewels_exposed, mean_risk_score, path_signatures
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                report.scenario_id,
                report.scenario_name,
                created_at,
                report.summary.attack_paths_count,
                report.summary.critical_paths_count,
                report.summary.crown_jewels_exposed,
                report.summary.mean_risk_score,
                json.dumps(sigs),
            ),
        )
        conn.commit()

    return ScanRecord(
        id=scan_id,
        scenario_id=report.scenario_id,
        scenario_name=report.scenario_name,
        created_at=created_at,
        attack_paths_count=report.summary.attack_paths_count,
        critical_paths_count=report.summary.critical_paths_count,
        crown_jewels_exposed=report.summary.crown_jewels_exposed,
        mean_risk_score=report.summary.mean_risk_score,
    )


def list_scans(limit: int = 20, db_path: str | None = None) -> list[ScanRecord]:
    """Return recent scan snapshots ordered newest-first."""
    with closing(_get_conn(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT id, scenario_id, scenario_name, created_at,
                   attack_paths_count, critical_paths_count,
                   crown_jewels_exposed, mean_risk_score
            FROM scans
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [ScanRecord(**dict(r)) for r in rows]


def _get_scan_row(scan_id: str, db_path: str | None = None) -> dict[str, Any] | None:
    with closing(_get_conn(db_path)) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None


def compute_drift(
    baseline_scan_id: str,
    current_scan_id: str,
    db_path: str | None = None,
) -> DriftResult:
    """Compare two persisted scans and return new/resolved attack paths and deltas."""
    base = _get_scan_row(baseline_scan_id, db_path)
    curr = _get_scan_row(current_scan_id, db_path)
    if not base or not curr:
        missing = baseline_scan_id if not base else current_scan_id
        raise ValueError(f"Scan '{missing}' not found")

    base_sigs = set(json.loads(base["path_signatures"]))
    curr_sigs = set(json.loads(curr["path_signatures"]))

    new_paths = sorted(curr_sigs - base_sigs)
    resolved_paths = sorted(base_sigs - curr_sigs)
    paths_delta = curr["attack_paths_count"] - base["attack_paths_count"]
    risk_delta = round(curr["mean_risk_score"] - base["mean_risk_score"], 1)

    if paths_delta > 0 or new_paths:
        status = "REGRESSED"
    elif paths_delta < 0 or resolved_paths:
        status = "IMPROVED"
    else:
        status = "UNCHANGED"

    return DriftResult(
        baseline_scan_id=baseline_scan_id,
        current_scan_id=current_scan_id,
        status=status,
        paths_delta=paths_delta,
        risk_delta=risk_delta,
        new_paths=new_paths,
        resolved_paths=resolved_paths,
    )
