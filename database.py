import sqlite3
import json
from datetime import datetime
from pathlib import Path
from typing import Optional
from config import DB_PATH


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            location    TEXT NOT NULL,
            category    TEXT NOT NULL,
            started_at  TEXT NOT NULL,
            finished_at TEXT,
            total       INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS businesses (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id       INTEGER REFERENCES scans(id),
            name          TEXT NOT NULL,
            website       TEXT,
            phone         TEXT,
            email         TEXT,
            address       TEXT,
            maps_url      TEXT,
            domain        TEXT,
            discovered_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS findings (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            business_id    INTEGER REFERENCES businesses(id),
            category       TEXT NOT NULL,
            finding_key    TEXT NOT NULL,
            severity       TEXT NOT NULL,
            detail         TEXT,
            raw_json       TEXT
        );

        CREATE TABLE IF NOT EXISTS ai_analysis (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            business_id     INTEGER REFERENCES businesses(id) UNIQUE,
            risk_score      INTEGER,
            risk_label      TEXT,
            top_issues      TEXT,
            outreach_email  TEXT,
            summary         TEXT,
            analysed_at     TEXT NOT NULL
        );
        """)


def create_scan(location: str, category: str) -> int:
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO scans (location, category, started_at) VALUES (?, ?, ?)",
            (location, category, datetime.now().isoformat()),
        )
        return cur.lastrowid


def finish_scan(scan_id: int, total: int) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE scans SET finished_at=?, total=? WHERE id=?",
            (datetime.now().isoformat(), total, scan_id),
        )


def save_business(scan_id: int, data: dict) -> int:
    with _connect() as conn:
        cur = conn.execute(
            """INSERT INTO businesses
               (scan_id, name, website, phone, email, address, maps_url, domain, discovered_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                scan_id,
                data.get("name", ""),
                data.get("website", ""),
                data.get("phone", ""),
                data.get("email", ""),
                data.get("address", ""),
                data.get("maps_url", ""),
                data.get("domain", ""),
                datetime.now().isoformat(),
            ),
        )
        return cur.lastrowid


def save_finding(business_id: int, category: str, key: str, severity: str,
                 detail: str = "", raw: Optional[dict] = None) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO findings (business_id, category, finding_key, severity, detail, raw_json)
               VALUES (?,?,?,?,?,?)""",
            (business_id, category, key, severity, detail, json.dumps(raw) if raw else None),
        )


def save_ai_analysis(business_id: int, analysis: dict) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT OR REPLACE INTO ai_analysis
               (business_id, risk_score, risk_label, top_issues, outreach_email, summary, analysed_at)
               VALUES (?,?,?,?,?,?,?)""",
            (
                business_id,
                analysis.get("risk_score"),
                analysis.get("risk_label"),
                json.dumps(analysis.get("top_issues", [])),
                analysis.get("outreach_email", ""),
                analysis.get("summary", ""),
                datetime.now().isoformat(),
            ),
        )


def get_scan_history(limit: int = 10) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """SELECT s.id, s.location, s.category, s.started_at, s.finished_at, s.total,
                      COUNT(b.id) as business_count
               FROM scans s LEFT JOIN businesses b ON b.scan_id = s.id
               GROUP BY s.id ORDER BY s.started_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_all_results(scan_id: int) -> list[dict]:
    with _connect() as conn:
        businesses = conn.execute(
            "SELECT * FROM businesses WHERE scan_id=?", (scan_id,)
        ).fetchall()
        results = []
        for biz in businesses:
            biz_dict = dict(biz)
            findings = conn.execute(
                "SELECT * FROM findings WHERE business_id=?", (biz["id"],)
            ).fetchall()
            ai = conn.execute(
                "SELECT * FROM ai_analysis WHERE business_id=?", (biz["id"],)
            ).fetchone()
            biz_dict["findings"] = [dict(f) for f in findings]
            biz_dict["ai"] = dict(ai) if ai else {}
            results.append(biz_dict)
        return results
