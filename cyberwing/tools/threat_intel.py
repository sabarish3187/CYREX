"""
Offline threat intelligence database for CyberWing.
Two capabilities:
1. Editable IOC watchlist: officers can manually flag IPs, phones, UIDs as known threats
2. Cross-session IOC correlation: automatically records and queries seen IOCs across cases

Uses SQLite — fully offline, no external dependencies.
"""
from __future__ import annotations
import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

INTEL_DB_PATH = Path("./cyberwing_intel.db")
_db_lock = threading.Lock()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(INTEL_DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the threat intel database. Safe to call multiple times."""
    with _db_lock:
        conn = _get_conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_value TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                label TEXT,
                severity TEXT DEFAULT 'HIGH',
                case_id TEXT,
                notes TEXT,
                added_by TEXT DEFAULT 'system',
                added_at TEXT NOT NULL,
                UNIQUE(ioc_value, ioc_type)
            );

            CREATE TABLE IF NOT EXISTS seen_iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_value TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                session_id TEXT NOT NULL,
                case_title TEXT,
                first_seen TEXT NOT NULL,
                severity TEXT,
                UNIQUE(ioc_value, ioc_type, session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_watchlist_value ON watchlist(ioc_value);
            CREATE INDEX IF NOT EXISTS idx_seen_value ON seen_iocs(ioc_value);
            CREATE INDEX IF NOT EXISTS idx_seen_session ON seen_iocs(session_id);
        """)
        conn.commit()
        conn.close()


def record_session_iocs(session_id: str, iocs: List[Dict], case_title: str = ""):
    """Record all IOCs from a session. Called automatically after pipeline."""
    if not iocs:
        return
    try:
        init_db()
        now = datetime.now().isoformat()
        with _db_lock:
            conn = _get_conn()
            for ioc in iocs[:500]:  # Cap at 500 per session
                val = str(ioc.get("value", "")).strip()
                itype = str(ioc.get("type", "")).strip()
                sev = str(ioc.get("severity", "MEDIUM"))
                if not val or not itype:
                    continue
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO seen_iocs
                        (ioc_value, ioc_type, session_id, case_title, first_seen, severity)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (val, itype, session_id, case_title[:120], now, sev))
                except Exception:
                    pass
            conn.commit()
            conn.close()
    except Exception as e:
        print(f"[THREAT_INTEL] record_session_iocs error: {e}")


def find_related_cases(iocs: List[Dict], current_session_id: str = "") -> List[Dict]:
    """
    For a list of IOCs, find which other sessions/cases have seen them.
    Returns a list of correlation hits.
    """
    if not iocs:
        return []
    try:
        init_db()
        values = [str(ioc.get("value", "")).strip() for ioc in iocs if ioc.get("value")]
        values = list(set(v for v in values if v))[:200]

        if not values:
            return []

        with _db_lock:
            conn = _get_conn()
            placeholders = ",".join("?" * len(values))
            rows = conn.execute(f"""
                SELECT ioc_value, ioc_type, session_id, case_title, first_seen, severity
                FROM seen_iocs
                WHERE ioc_value IN ({placeholders})
                AND session_id != ?
                ORDER BY first_seen DESC
                LIMIT 50
            """, values + [current_session_id]).fetchall()
            conn.close()

        correlations = []
        seen_pairs = set()
        for row in rows:
            key = (row["ioc_value"], row["session_id"])
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            correlations.append({
                "ioc_value": row["ioc_value"],
                "ioc_type": row["ioc_type"],
                "session_id": row["session_id"],
                "case_title": row["case_title"] or "Unknown Case",
                "first_seen": row["first_seen"],
                "severity": row["severity"],
            })
        return correlations
    except Exception as e:
        print(f"[THREAT_INTEL] find_related_cases error: {e}")
        return []


def check_watchlist(ioc_values: List[str]) -> Dict[str, Dict]:
    """Check if any IOC values are in the officer watchlist. Returns dict keyed by value."""
    if not ioc_values:
        return {}
    try:
        init_db()
        values = list(set(str(v).strip() for v in ioc_values if v))[:200]
        with _db_lock:
            conn = _get_conn()
            placeholders = ",".join("?" * len(values))
            rows = conn.execute(f"""
                SELECT ioc_value, ioc_type, label, severity, case_id, notes
                FROM watchlist WHERE ioc_value IN ({placeholders})
            """, values).fetchall()
            conn.close()
        return {
            row["ioc_value"]: {
                "type": row["ioc_type"],
                "label": row["label"],
                "severity": row["severity"],
                "case_id": row["case_id"],
                "notes": row["notes"],
            }
            for row in rows
        }
    except Exception as e:
        print(f"[THREAT_INTEL] check_watchlist error: {e}")
        return {}


def add_to_watchlist(
    ioc_value: str,
    ioc_type: str,
    label: str,
    severity: str = "HIGH",
    case_id: str = "",
    notes: str = "",
    added_by: str = "officer",
) -> bool:
    """Manually add an IOC to the officer watchlist."""
    try:
        init_db()
        with _db_lock:
            conn = _get_conn()
            conn.execute("""
                INSERT OR REPLACE INTO watchlist
                (ioc_value, ioc_type, label, severity, case_id, notes, added_by, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (ioc_value.strip(), ioc_type.strip(), label, severity, case_id, notes, added_by, datetime.now().isoformat()))
            conn.commit()
            conn.close()
        return True
    except Exception as e:
        print(f"[THREAT_INTEL] add_to_watchlist error: {e}")
        return False


def remove_from_watchlist(ioc_value: str, ioc_type: str) -> bool:
    """Remove an IOC from watchlist."""
    try:
        init_db()
        with _db_lock:
            conn = _get_conn()
            conn.execute("DELETE FROM watchlist WHERE ioc_value=? AND ioc_type=?", (ioc_value, ioc_type))
            conn.commit()
            conn.close()
        return True
    except Exception:
        return False


def get_watchlist(limit: int = 200) -> List[Dict]:
    """Get all entries in the watchlist."""
    try:
        init_db()
        with _db_lock:
            conn = _get_conn()
            rows = conn.execute("SELECT * FROM watchlist ORDER BY added_at DESC LIMIT ?", (limit,)).fetchall()
            conn.close()
        return [dict(r) for r in rows]
    except Exception:
        return []


def get_ioc_stats() -> Dict:
    """Get summary stats for the threat intel database."""
    try:
        init_db()
        with _db_lock:
            conn = _get_conn()
            watchlist_count = conn.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0]
            seen_count = conn.execute("SELECT COUNT(DISTINCT ioc_value) FROM seen_iocs").fetchone()[0]
            session_count = conn.execute("SELECT COUNT(DISTINCT session_id) FROM seen_iocs").fetchone()[0]
            conn.close()
        return {
            "watchlist_entries": watchlist_count,
            "unique_iocs_seen": seen_count,
            "sessions_indexed": session_count,
        }
    except Exception:
        return {"watchlist_entries": 0, "unique_iocs_seen": 0, "sessions_indexed": 0}
