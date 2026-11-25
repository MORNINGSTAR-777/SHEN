"""SHEN Database Layer.

Provides local SQLite persistence by default with PostgreSQL compatibility,
managing tenants, runtime events, security alerts, cross-cloud incidents,
federated learning rounds, simulation sessions, and adaptive response actions.
"""
from __future__ import annotations
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

DB_FILE = Path(os.getenv("SHEN_DB_PATH", Path(__file__).resolve().parent / "shen_security.db"))


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_FILE), timeout=30.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize database tables and seed baseline tenants."""
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.executescript("""
        CREATE TABLE IF NOT EXISTS tenants (
            tenant_id TEXT PRIMARY KEY,
            tenant_name TEXT NOT NULL,
            namespace TEXT NOT NULL UNIQUE,
            cloud_profile TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            requests_processed INTEGER DEFAULT 0,
            normal_events INTEGER DEFAULT 0,
            suspicious_events INTEGER DEFAULT 0,
            last_event_at TEXT,
            sensor_status TEXT DEFAULT 'monitoring',
            detection_status TEXT DEFAULT 'ready'
        );

        CREATE TABLE IF NOT EXISTS events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
            timestamp TEXT NOT NULL,
            rule TEXT NOT NULL,
            priority TEXT NOT NULL,
            process_category TEXT,
            event_type TEXT,
            raw_json TEXT,
            is_suspicious INTEGER DEFAULT 0,
            confidence REAL DEFAULT 0.0,
            ground_truth INTEGER DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
            event_type TEXT NOT NULL,
            risk_score REAL NOT NULL,
            severity TEXT NOT NULL,
            ml_confidence REAL DEFAULT 0.0,
            context_risk REAL DEFAULT 0.0,
            status TEXT NOT NULL DEFAULT 'open',
            details TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS incidents (
            incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            signature TEXT,
            severity TEXT NOT NULL DEFAULT 'medium',
            risk_score REAL DEFAULT 50.0,
            status TEXT NOT NULL DEFAULT 'investigating',
            tenant_ids TEXT NOT NULL,
            event_ids TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS federated_rounds (
            round_id INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            participating_clients INTEGER NOT NULL,
            global_loss REAL,
            global_accuracy REAL,
            global_f1 REAL,
            notes TEXT
        );

        CREATE TABLE IF NOT EXISTS response_actions (
            action_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
            tenant_id TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            approved_by TEXT,
            approved_at TEXT,
            policy_yaml TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS simulation_sessions (
            session_id TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'idle',
            speed REAL DEFAULT 1.0,
            started_at TEXT,
            ended_at TEXT,
            total_events INTEGER DEFAULT 0,
            normal_events INTEGER DEFAULT 0,
            suspicious_events INTEGER DEFAULT 0,
            incidents_count INTEGER DEFAULT 0,
            final_report TEXT
        );

        CREATE TABLE IF NOT EXISTS dataset_metadata (
            dataset_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source TEXT NOT NULL,
            records_count INTEGER DEFAULT 0,
            features_mapped INTEGER DEFAULT 8,
            label_distribution TEXT,
            status TEXT NOT NULL DEFAULT 'ready',
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS threat_techniques (
            technique_id TEXT PRIMARY KEY,
            technique_name TEXT NOT NULL,
            tactic TEXT NOT NULL,
            tactic_id TEXT NOT NULL,
            description TEXT,
            url TEXT,
            default_severity TEXT DEFAULT 'high',
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS event_technique_mappings (
            mapping_id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL REFERENCES events(event_id),
            technique_id TEXT NOT NULL,
            technique_name TEXT NOT NULL,
            tactic TEXT NOT NULL,
            confidence REAL NOT NULL,
            rationale TEXT NOT NULL,
            evidence TEXT,
            tenant_id TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS attack_graph_nodes (
            node_id TEXT PRIMARY KEY,
            node_type TEXT NOT NULL,
            label TEXT NOT NULL,
            tenant_id TEXT,
            properties TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );

        CREATE TABLE IF NOT EXISTS attack_graph_edges (
            edge_id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            confidence REAL DEFAULT 1.0,
            rationale TEXT,
            supporting_event_ids TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );
        """)

        # Add any missing columns to existing tables safely
        try:
            cursor.execute("ALTER TABLE tenants ADD COLUMN requests_processed INTEGER DEFAULT 0")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE tenants ADD COLUMN normal_events INTEGER DEFAULT 0")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE tenants ADD COLUMN suspicious_events INTEGER DEFAULT 0")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE tenants ADD COLUMN last_event_at TEXT")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE tenants ADD COLUMN sensor_status TEXT DEFAULT 'monitoring'")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE tenants ADD COLUMN detection_status TEXT DEFAULT 'ready'")
        except Exception:
            pass

        try:
            cursor.execute("ALTER TABLE events ADD COLUMN is_suspicious INTEGER DEFAULT 0")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE events ADD COLUMN confidence REAL DEFAULT 0.0")
        except Exception:
            pass
        try:
            cursor.execute("ALTER TABLE events ADD COLUMN ground_truth INTEGER DEFAULT 0")
        except Exception:
            pass

        # Seed initial tenants if table is empty
        cursor.execute("SELECT COUNT(*) FROM tenants")
        if cursor.fetchone()[0] == 0:
            cursor.executemany(
                """
                INSERT INTO tenants (tenant_id, tenant_name, namespace, cloud_profile, status, requests_processed, normal_events, suspicious_events, sensor_status, detection_status)
                VALUES (?, ?, ?, ?, 'active', 0, 0, 0, 'active', 'ready')
                """,
                [
                    ("T001", "AWS Cloud Environment", "tenant-aws", "aws-simulated"),
                    ("T002", "Azure Cloud Environment", "tenant-azure", "azure-simulated"),
                    ("T003", "Google Cloud Platform", "tenant-gcp", "gcp-simulated"),
                ],
            )

        # Seed MITRE ATT&CK techniques catalogue
        cursor.execute("SELECT COUNT(*) FROM threat_techniques")
        if cursor.fetchone()[0] == 0:
            from intelligence.mitre_catalogue import MITRE_ATTACK_CATALOGUE
            tech_rows = [
                (
                    t["technique_id"],
                    t["technique_name"],
                    t["tactic"],
                    t["tactic_id"],
                    t["description"],
                    t["url"],
                    t.get("default_severity", "high"),
                )
                for t in MITRE_ATTACK_CATALOGUE.values()
            ]
            cursor.executemany(
                """
                INSERT INTO threat_techniques (technique_id, technique_name, tactic, tactic_id, description, url, default_severity)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                tech_rows,
            )

        # Database Repair / Migration: Clean up legacy duplicate empty incidents and backfill evidence
        try:
            # 1. Remove inflated duplicate empty incidents from generic non-suspicious patterns
            cursor.execute(
                """
                DELETE FROM incidents 
                WHERE (event_ids = '[]' OR event_ids IS NULL)
                  AND (signature LIKE 'normal:web:%' OR signature LIKE 'normal:%')
                """
            )

            # 2. For any remaining legitimate incidents with empty event_ids, backfill events
            cursor.execute("SELECT incident_id, signature, tenant_ids, event_ids FROM incidents WHERE event_ids = '[]' OR event_ids IS NULL")
            empty_incidents = cursor.fetchall()
            for inc in empty_incidents:
                inc_id = inc["incident_id"]
                sig = inc["signature"]
                cursor.execute(
                    "SELECT event_id FROM events WHERE raw_json LIKE ? ORDER BY event_id ASC LIMIT 20",
                    (f"%{sig}%",),
                )
                ev_matches = [r[0] for r in cursor.fetchall()]
                if ev_matches:
                    cursor.execute("UPDATE incidents SET event_ids = ? WHERE incident_id = ?", (json.dumps(ev_matches), inc_id))

            # 3. Backfill empty evidence in event_technique_mappings from parent event
            cursor.execute("SELECT mapping_id, event_id, evidence, technique_id FROM event_technique_mappings WHERE evidence = '{}' OR evidence = '' OR evidence IS NULL")
            empty_maps = cursor.fetchall()
            for m in empty_maps:
                mid = m["mapping_id"]
                eid = m["event_id"]
                cursor.execute("SELECT raw_json, rule, tenant_id FROM events WHERE event_id = ?", (eid,))
                ev_data = cursor.fetchone()
                if ev_data:
                    raw = json.loads(ev_data[0]) if ev_data[0] else {}
                    proc = raw.get("output_fields", {}).get("proc.name") or raw.get("process_category") or "unknown"
                    evidence_payload = {
                        "process_name": proc,
                        "rule": ev_data[1] or raw.get("rule"),
                        "tenant_id": ev_data[2] or raw.get("tenant_id"),
                        "technique_id": m["technique_id"],
                    }
                    cursor.execute("UPDATE event_technique_mappings SET evidence = ? WHERE mapping_id = ?", (json.dumps(evidence_payload), mid))
        except Exception:
            pass
        conn.commit()


# --- Tenant Operations ---

def get_all_tenants() -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM tenants ORDER BY tenant_id")
        return [dict(row) for row in cursor.fetchall()]


def update_tenant_telemetry(tenant_id: str, is_suspicious: bool, timestamp: str) -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        if is_suspicious:
            cursor.execute(
                """
                UPDATE tenants
                SET requests_processed = requests_processed + 1,
                    suspicious_events = suspicious_events + 1,
                    last_event_at = ?,
                    detection_status = 'suspicious_detected'
                WHERE tenant_id = ?
                """,
                (timestamp, tenant_id),
            )
        else:
            cursor.execute(
                """
                UPDATE tenants
                SET requests_processed = requests_processed + 1,
                    normal_events = normal_events + 1,
                    last_event_at = ?,
                    detection_status = 'normal'
                WHERE tenant_id = ?
                """,
                (timestamp, tenant_id),
            )
        conn.commit()


# --- Event Operations ---

def record_event(tenant_id: str, timestamp: str, rule: str, priority: str,
                 process_category: str, event_type: str, raw_json: dict[str, Any],
                 is_suspicious: bool = False, confidence: float = 0.0,
                 ground_truth: int = 0) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO events (tenant_id, timestamp, rule, priority, process_category, event_type, raw_json, is_suspicious, confidence, ground_truth)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (tenant_id, timestamp, rule, priority, process_category, event_type,
             json.dumps(raw_json), 1 if is_suspicious else 0, confidence, ground_truth),
        )
        conn.commit()
        event_id = cursor.lastrowid or 0

    # Also update tenant telemetry counters
    update_tenant_telemetry(tenant_id, is_suspicious, timestamp)
    return event_id


def get_events(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        if tenant_id:
            cursor.execute(
                "SELECT * FROM events WHERE tenant_id = ? ORDER BY event_id DESC LIMIT ?",
                (tenant_id, limit),
            )
        else:
            cursor.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT ?", (limit,))
        rows = [dict(row) for row in cursor.fetchall()]
        for r in rows:
            if r.get("raw_json"):
                try:
                    r["raw_json"] = json.loads(r["raw_json"])
                except Exception:
                    pass
        return rows


# --- Alert Operations ---

def _json_serialize(obj: Any) -> str:
    def _default(o: Any) -> Any:
        if hasattr(o, "item"):
            return o.item()
        if hasattr(o, "tolist"):
            return o.tolist()
        return str(o)
    return json.dumps(obj, default=_default)


def create_alert(tenant_id: str, event_type: str, risk_score: float, severity: str,
                 ml_confidence: float = 0.0, context_risk: float = 0.0,
                 details: Optional[dict[str, Any]] = None) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO alerts (tenant_id, event_type, risk_score, severity, ml_confidence, context_risk, status, details)
            VALUES (?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (tenant_id, event_type, risk_score, severity, ml_confidence, context_risk,
             _json_serialize(details or {})),
        )
        alert_id = cursor.lastrowid or 0
        conn.commit()
        return alert_id


def get_alerts(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        if tenant_id:
            cursor.execute(
                "SELECT * FROM alerts WHERE tenant_id = ? ORDER BY alert_id DESC LIMIT ?",
                (tenant_id, limit),
            )
        else:
            cursor.execute("SELECT * FROM alerts ORDER BY alert_id DESC LIMIT ?", (limit,))
        rows = [dict(row) for row in cursor.fetchall()]
        for r in rows:
            if r.get("details"):
                try:
                    r["details"] = json.loads(r["details"])
                except Exception:
                    pass
        return rows


def get_alert_by_id(alert_id: int) -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        row = cursor.fetchone()
        if not row:
            return None
        res = dict(row)
        if res.get("details"):
            try:
                res["details"] = json.loads(res["details"])
            except Exception:
                pass
        return res


# --- Incident Operations (Cross-Tenant) ---

def record_incident(title: str, description: str, signature: str, severity: str,
                    risk_score: float, tenant_ids: list[str], event_ids: list[int]) -> int:
    incident_id, _ = record_or_update_incident(
        title=title,
        description=description,
        signature=signature,
        severity=severity,
        risk_score=risk_score,
        tenant_ids=tenant_ids,
        event_ids=event_ids,
    )
    return incident_id


def record_or_update_incident(
    title: str,
    description: str,
    signature: str,
    severity: str,
    risk_score: float,
    tenant_ids: list[str],
    event_ids: list[int],
    window_seconds: int = 300,
) -> tuple[int, bool]:
    """Record a new incident or update an existing active incident if within correlation window."""
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()

        # Check for existing active incident with same signature
        cursor.execute(
            """
            SELECT incident_id, tenant_ids, event_ids, risk_score, severity, updated_at
            FROM incidents
            WHERE signature = ? AND status != 'resolved'
            ORDER BY incident_id DESC LIMIT 1
            """,
            (signature,),
        )
        existing = cursor.fetchone()

        if existing:
            # Check time window from last update
            is_within_window = True
            try:
                last_updated = datetime.fromisoformat(str(existing["updated_at"]).replace("Z", "+00:00"))
                if last_updated.tzinfo is None:
                    last_updated = last_updated.replace(tzinfo=timezone.utc)
                now_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
                if (now_dt - last_updated).total_seconds() > window_seconds:
                    is_within_window = False
            except Exception:
                pass

            if is_within_window:
                inc_id = existing["incident_id"]
                try:
                    raw_tenants = existing["tenant_ids"]
                    curr_tenants = json.loads(raw_tenants) if isinstance(raw_tenants, str) and raw_tenants.startswith("[") else [raw_tenants]
                except Exception:
                    curr_tenants = []
                try:
                    raw_events = existing["event_ids"]
                    curr_events = json.loads(raw_events) if isinstance(raw_events, str) and raw_events.startswith("[") else []
                except Exception:
                    curr_events = []

                merged_tenants = sorted(list(set(curr_tenants + tenant_ids)))
                # Preserve event order and uniqueness
                seen_events = set(curr_events)
                merged_events = list(curr_events)
                for eid in event_ids:
                    if eid and eid not in seen_events:
                        seen_events.add(eid)
                        merged_events.append(eid)

                updated_severity = "critical" if (severity == "critical" or len(merged_tenants) >= 3) else "high"
                updated_risk = max(float(existing["risk_score"]), float(risk_score))
                updated_title = f"Coordinated Multi-Cloud Attack [{signature}] ({len(merged_tenants)} Clouds, {len(merged_events)} Events)"

                cursor.execute(
                    """
                    UPDATE incidents
                    SET title = ?, tenant_ids = ?, event_ids = ?, severity = ?, risk_score = ?, updated_at = ?
                    WHERE incident_id = ?
                    """,
                    (
                        updated_title,
                        json.dumps(merged_tenants),
                        json.dumps(merged_events),
                        updated_severity,
                        updated_risk,
                        now,
                        inc_id,
                    ),
                )
                conn.commit()
                return inc_id, False

        # If no active incident found within window, insert new
        cursor.execute(
            """
            INSERT INTO incidents (title, description, signature, severity, risk_score, status, tenant_ids, event_ids, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'investigating', ?, ?, ?, ?)
            """,
            (title, description, signature, severity, risk_score,
             json.dumps(tenant_ids), json.dumps(event_ids), now, now),
        )
        incident_id = cursor.lastrowid or 0
        conn.commit()
        return incident_id, True


def get_incidents(limit: int = 20) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents ORDER BY incident_id DESC LIMIT ?", (limit,))
        rows = [dict(row) for row in cursor.fetchall()]
        for r in rows:
            try:
                r["tenant_ids"] = json.loads(r["tenant_ids"])
            except Exception:
                pass
            try:
                r["event_ids"] = json.loads(r["event_ids"])
            except Exception:
                pass
        return rows


def get_incident_by_id(incident_id: int) -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cursor.fetchone()
        if not row:
            return None
        res = dict(row)
        try:
            res["tenant_ids"] = json.loads(res["tenant_ids"])
        except Exception:
            pass
        try:
            res["event_ids"] = json.loads(res["event_ids"])
        except Exception:
            pass
        return res


# --- Response Action Operations ---

def record_response_action(alert_id: int, tenant_id: str, action: str,
                           status: str = "pending", policy_yaml: str = "") -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO response_actions (alert_id, tenant_id, action, status, policy_yaml)
            VALUES (?, ?, ?, ?, ?)
            """,
            (alert_id, tenant_id, action, status, policy_yaml),
        )
        action_id = cursor.lastrowid or 0
        conn.commit()
        return action_id


def update_response_action(action_id: int, status: str, approved_by: Optional[str] = None) -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            UPDATE response_actions
            SET status = ?, approved_by = ?, approved_at = ?
            WHERE action_id = ?
            """,
            (status, approved_by, now if status == "approved" else None, action_id),
        )
        cursor.execute("SELECT alert_id FROM response_actions WHERE action_id = ?", (action_id,))
        row = cursor.fetchone()
        if row:
            alert_status = "quarantined" if status == "approved" else ("rejected" if status == "rejected" else "in_progress")
            cursor.execute("UPDATE alerts SET status = ? WHERE alert_id = ?", (alert_status, row[0]))
        conn.commit()


def get_response_actions(limit: int = 50) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM response_actions ORDER BY action_id DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]


# --- Federated Rounds ---

def record_federated_round(round_id: int, participating_clients: int,
                           global_loss: float, global_accuracy: float,
                           global_f1: float, notes: str = "") -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO federated_rounds
            (round_id, created_at, participating_clients, global_loss, global_accuracy, global_f1, notes)
            VALUES (?, datetime('now', 'utc'), ?, ?, ?, ?, ?)
            """,
            (round_id, participating_clients, global_loss, global_accuracy, global_f1, notes),
        )
        conn.commit()


def get_federated_rounds() -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM federated_rounds ORDER BY round_id ASC")
        return [dict(row) for row in cursor.fetchall()]


# --- Simulation Sessions ---

def save_simulation_session(session_id: str, mode: str, status: str, speed: float = 1.0,
                            total_events: int = 0, normal_events: int = 0,
                            suspicious_events: int = 0, incidents_count: int = 0,
                            final_report: Optional[dict[str, Any]] = None) -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            INSERT OR REPLACE INTO simulation_sessions
            (session_id, mode, status, speed, started_at, ended_at, total_events, normal_events, suspicious_events, incidents_count, final_report)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, mode, status, speed, now, now if status in ["completed", "stopped"] else None,
             total_events, normal_events, suspicious_events, incidents_count,
             json.dumps(final_report) if final_report else None),
        )
        conn.commit()


def get_latest_session() -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM simulation_sessions ORDER BY rowid DESC LIMIT 1")
        row = cursor.fetchone()
        if not row:
            return None
        res = dict(row)
        if res.get("final_report"):
            try:
                res["final_report"] = json.loads(res["final_report"])
            except Exception:
                pass
        return res


def reset_simulation_state() -> None:
    """Reset live operational counters without deleting historical tenant definitions."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE tenants
            SET requests_processed = 0, normal_events = 0, suspicious_events = 0,
                last_event_at = NULL, detection_status = 'ready'
        """)
        conn.commit()


# --- Analytics & Summary ---

def get_stats() -> dict[str, Any]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM events")
        total_events = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM events WHERE is_suspicious = 1")
        suspicious_events = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM alerts")
        total_alerts = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'high' OR risk_score >= 70")
        high_risk_alerts = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM incidents")
        total_incidents = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM response_actions WHERE status = 'approved'")
        quarantined_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM response_actions WHERE status = 'pending'")
        pending_approvals = cursor.fetchone()[0]
        cursor.execute("SELECT MAX(round_id) FROM federated_rounds")
        latest_round = cursor.fetchone()[0] or 0

        # Tenant breakdown
        cursor.execute("SELECT * FROM tenants ORDER BY tenant_id")
        tenant_stats = [dict(row) for row in cursor.fetchall()]

        # Average risk score
        cursor.execute("SELECT AVG(risk_score) FROM alerts")
        avg_risk = cursor.fetchone()[0] or 0.0

        current_risk_level = "low"
        if avg_risk >= 70:
            current_risk_level = "high"
        elif avg_risk >= 31:
            current_risk_level = "medium"

        return {
            "total_events": total_events,
            "suspicious_events": suspicious_events,
            "total_alerts": total_alerts,
            "high_risk_alerts": high_risk_alerts,
            "total_incidents": total_incidents,
            "quarantined_count": quarantined_count,
            "pending_approvals": pending_approvals,
            "latest_round": latest_round,
            "current_risk_level": current_risk_level,
            "avg_risk_score": round(avg_risk, 2),
            "tenants": tenant_stats,
        }


def get_analytics_data() -> dict[str, Any]:
    """Provide historical and aggregated data for all Recharts visualizations."""
    with get_connection() as conn:
        cursor = conn.cursor()

        # 1. Activity over time (grouped by tenant)
        cursor.execute("""
            SELECT tenant_id, COUNT(*) as count, is_suspicious
            FROM events
            GROUP BY tenant_id, is_suspicious
        """)
        activity_rows = cursor.fetchall()

        # 2. Risk distribution
        cursor.execute("""
            SELECT severity, COUNT(*) as count
            FROM alerts
            GROUP BY severity
        """)
        severity_dist = {row["severity"]: row["count"] for row in cursor.fetchall()}

        # 3. Federated convergence history
        cursor.execute("SELECT round_id, global_loss, global_accuracy, global_f1 FROM federated_rounds ORDER BY round_id ASC")
        fl_rounds = [dict(r) for r in cursor.fetchall()]

        # 4. Confusion matrix from ground truth vs prediction
        cursor.execute("""
            SELECT ground_truth, is_suspicious, COUNT(*) as count
            FROM events
            GROUP BY ground_truth, is_suspicious
        """)
        cm_rows = cursor.fetchall()
        tp = fp = fn = tn = 0
        for r in cm_rows:
            gt, pred, count = r["ground_truth"], r["is_suspicious"], r["count"]
            if gt == 1 and pred == 1:
                tp += count
            elif gt == 0 and pred == 1:
                fp += count
            elif gt == 1 and pred == 0:
                fn += count
            elif gt == 0 and pred == 0:
                tn += count

        return {
            "activity": [dict(r) for r in activity_rows],
            "severity_distribution": severity_dist,
            "federated_performance": fl_rounds,
            "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        }


def record_technique_mapping(
    event_id: int,
    technique_id: str,
    technique_name: str,
    tactic: str,
    confidence: float,
    rationale: str,
    evidence: str,
    tenant_id: str,
) -> int:
    """Persist an event to MITRE ATT&CK technique mapping."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO event_technique_mappings (
                event_id, technique_id, technique_name, tactic, confidence, rationale, evidence, tenant_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(event_id),
                str(technique_id),
                str(technique_name),
                str(tactic),
                float(confidence),
                str(rationale),
                str(evidence),
                str(tenant_id),
            ),
        )
        conn.commit()
        return cursor.lastrowid


def get_technique_mappings(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    """Retrieve MITRE ATT&CK mappings with associated event context."""
    with get_connection() as conn:
        cursor = conn.cursor()
        if tenant_id:
            cursor.execute(
                """
                SELECT m.*, e.timestamp, e.rule, e.is_suspicious, e.confidence as model_confidence
                FROM event_technique_mappings m
                LEFT JOIN events e ON m.event_id = e.event_id
                WHERE m.tenant_id = ?
                ORDER BY m.mapping_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            )
        else:
            cursor.execute(
                """
                SELECT m.*, e.timestamp, e.rule, e.is_suspicious, e.confidence as model_confidence
                FROM event_technique_mappings m
                LEFT JOIN events e ON m.event_id = e.event_id
                ORDER BY m.mapping_id DESC
                LIMIT ?
                """,
                (limit,),
            )
        return [dict(r) for r in cursor.fetchall()]


def get_threat_intel_overview() -> dict[str, Any]:
    """Calculate aggregated threat intelligence metrics across all analyzed events."""
    with get_connection() as conn:
        cursor = conn.cursor()

        # 1. Total events analyzed
        cursor.execute("SELECT COUNT(*) FROM events")
        total_events = cursor.fetchone()[0]

        # 2. Total unique incidents
        cursor.execute("SELECT COUNT(*) FROM incidents")
        unique_incidents = cursor.fetchone()[0]

        # 3. Cross-cloud incidents (incidents with multiple tenant_ids)
        cursor.execute("SELECT tenant_ids FROM incidents")
        inc_rows = cursor.fetchall()
        cross_cloud_incidents = 0
        for r in inc_rows:
            try:
                tids_val = r["tenant_ids"]
                tids = json.loads(tids_val) if isinstance(tids_val, str) and tids_val.startswith("[") else [tids_val]
                if len(set(tids)) > 1:
                    cross_cloud_incidents += 1
            except Exception:
                pass

        # 4. Mapped vs unmapped events
        cursor.execute("SELECT COUNT(*) FROM event_technique_mappings WHERE technique_id != 'UNMAPPED'")
        mapped_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM event_technique_mappings WHERE technique_id = 'UNMAPPED'")
        unmapped_count = cursor.fetchone()[0]

        # 5. Critical and high-priority incidents
        cursor.execute("SELECT COUNT(*) FROM incidents WHERE LOWER(severity) IN ('high', 'critical')")
        critical_high_incidents = cursor.fetchone()[0]

        # 6. Active investigations
        cursor.execute("SELECT COUNT(*) FROM incidents WHERE status != 'resolved'")
        active_investigations = cursor.fetchone()[0]

        # 7. Recent intelligence records (last 5 mappings)
        cursor.execute("""
            SELECT m.*, e.rule, e.priority
            FROM event_technique_mappings m
            LEFT JOIN events e ON m.event_id = e.event_id
            ORDER BY m.mapping_id DESC
            LIMIT 5
        """)
        recent_records = [dict(r) for r in cursor.fetchall()]

        # 8. Tactic breakdown
        cursor.execute("""
            SELECT tactic, COUNT(*) as count
            FROM event_technique_mappings
            WHERE technique_id != 'UNMAPPED'
            GROUP BY tactic
            ORDER BY count DESC
        """)
        tactic_counts = {r["tactic"]: r["count"] for r in cursor.fetchall()}

        return {
            "total_events_analyzed": total_events,
            "unique_incidents": unique_incidents,
            "cross_cloud_incidents": cross_cloud_incidents,
            "mapped_events": mapped_count,
            "unmapped_events": unmapped_count,
            "critical_high_incidents": critical_high_incidents,
            "active_investigations": active_investigations,
            "recent_records": recent_records,
            "tactic_distribution": tactic_counts,
        }


def get_incident_investigation_detail(incident_id: int) -> Optional[dict[str, Any]]:
    """Retrieve comprehensive investigation details for an incident."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        inc_row = cursor.fetchone()
        if not inc_row:
            return None

        inc = dict(inc_row)
        try:
            raw_event_ids = inc["event_ids"]
            event_ids = json.loads(raw_event_ids) if isinstance(raw_event_ids, str) and raw_event_ids.startswith("[") else [int(raw_event_ids)]
        except Exception:
            event_ids = []

        try:
            raw_tenant_ids = inc["tenant_ids"]
            tenant_ids = json.loads(raw_tenant_ids) if isinstance(raw_tenant_ids, str) and raw_tenant_ids.startswith("[") else [raw_tenant_ids]
        except Exception:
            tenant_ids = []

        events_list = []
        mappings_list = []
        if event_ids:
            placeholders = ",".join("?" * len(event_ids))
            cursor.execute(f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC", event_ids)
            events_list = [dict(r) for r in cursor.fetchall()]

            cursor.execute(f"SELECT * FROM event_technique_mappings WHERE event_id IN ({placeholders})", event_ids)
            mappings_list = [dict(r) for r in cursor.fetchall()]

        return {
            "incident": inc,
            "tenant_ids": tenant_ids,
            "event_ids": event_ids,
            "events": events_list,
            "att_ck_mappings": mappings_list,
            "total_correlated_events": len(events_list),
            "is_cross_cloud": len(set(tenant_ids)) > 1,
        }


def save_graph_node(node_id: str, node_type: str, label: str, tenant_id: Optional[str], properties: dict[str, Any]) -> None:
    """Persist or update an attack graph node in the database."""
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            INSERT INTO attack_graph_nodes (node_id, node_type, label, tenant_id, properties, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET
                node_type = excluded.node_type,
                label = excluded.label,
                tenant_id = excluded.tenant_id,
                properties = excluded.properties,
                updated_at = excluded.updated_at
            """,
            (node_id, node_type, label, tenant_id, json.dumps(properties, default=str), now),
        )
        conn.commit()


def save_graph_edge(edge_id: str, source_id: str, target_id: str, relationship_type: str,
                    confidence: float, rationale: str, supporting_event_ids: list[int]) -> None:
    """Persist or update an attack graph edge in the database."""
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            INSERT INTO attack_graph_edges (edge_id, source_id, target_id, relationship_type, confidence, rationale, supporting_event_ids, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(edge_id) DO UPDATE SET
                confidence = excluded.confidence,
                rationale = excluded.rationale,
                supporting_event_ids = excluded.supporting_event_ids,
                updated_at = excluded.updated_at
            """,
            (edge_id, source_id, target_id, relationship_type, float(confidence), rationale, json.dumps(supporting_event_ids), now),
        )
        conn.commit()


def get_persisted_graph_elements() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Retrieve all persisted attack graph nodes and edges from database."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attack_graph_nodes")
        node_rows = cursor.fetchall()
        nodes = []
        for r in node_rows:
            d = dict(r)
            try:
                d["properties"] = json.loads(d["properties"])
            except Exception:
                d["properties"] = {}
            nodes.append(d)

        cursor.execute("SELECT * FROM attack_graph_edges")
        edge_rows = cursor.fetchall()
        edges = []
        for r in edge_rows:
            d = dict(r)
            try:
                d["supporting_event_ids"] = json.loads(d["supporting_event_ids"])
            except Exception:
                d["supporting_event_ids"] = []
            edges.append(d)

        return nodes, edges


