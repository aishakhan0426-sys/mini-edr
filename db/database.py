from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "edr.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS process_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                pid INTEGER NOT NULL,
                ppid INTEGER,
                name TEXT NOT NULL,
                cpu REAL NOT NULL,
                memory_mb REAL NOT NULL,
                io_read_bytes INTEGER NOT NULL DEFAULT 0,
                io_write_bytes INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                pid INTEGER,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            );

            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER REFERENCES alerts(id),
                pid INTEGER NOT NULL,
                action_taken TEXT NOT NULL,
                mode TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_process_logs_ts ON process_logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            """
        )


def insert_process_logs(rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0
    sql = """
        INSERT INTO process_logs (
            timestamp, pid, ppid, name, cpu, memory_mb, io_read_bytes, io_write_bytes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """
    values = [
        (
            r["timestamp"],
            r["pid"],
            r.get("ppid"),
            r["name"],
            float(r["cpu"]),
            float(r["memory_mb"]),
            int(r.get("io_read_bytes", 0)),
            int(r.get("io_write_bytes", 0)),
        )
        for r in rows
    ]
    with get_conn() as conn:
        conn.executemany(sql, values)
    return len(values)


def get_recent_processes(limit: int = 100) -> list[dict[str, Any]]:
    with get_conn() as conn:
        cur = conn.execute(
            "SELECT * FROM process_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in cur.fetchall()]
