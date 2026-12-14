import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "agentshield.db"


def _get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the audit_logs table if it does not exist."""
    with _get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                user_goal TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments TEXT NOT NULL,
                stage_triggered TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                intent_drift INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                redactions TEXT NOT NULL DEFAULT '[]',
                output_preview TEXT NOT NULL DEFAULT ''
            )
            """
        )


def log_event(event: dict) -> None:
    """Insert a new intercepted tool call into the audit log."""
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                id, timestamp, user_goal, tool_name, arguments,
                stage_triggered, decision, risk_score, intent_drift,
                reason, redactions, output_preview
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["id"],
                event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                event["user_goal"],
                event["tool_name"],
                json.dumps(event.get("arguments", {})),
                event["stage_triggered"],
                event["decision"],
                int(event["risk_score"]),
                1 if event.get("intent_drift") else 0,
                event["reason"],
                json.dumps(event.get("redactions", [])),
                event.get("output_preview", ""),
            ),
        )


def update_event(
    event_id: str,
    decision: str,
    output_preview: str = "",
    redactions: list[str] | None = None,
) -> None:
    """Update an event after human approval/denial or Stage 3 redaction."""
    with _get_connection() as conn:
        conn.execute(
            """
            UPDATE audit_logs
            SET decision = ?, output_preview = ?, redactions = ?
            WHERE id = ?
            """,
            (
                decision,
                output_preview,
                json.dumps(redactions or []),
                event_id,
            ),
        )


def get_recent_logs(limit: int = 50) -> list[dict]:
    """Return the newest audit log entries formatted as Python dicts."""
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()

    results = []
    for row in rows:
        item = dict(row)
        item["arguments"] = json.loads(item["arguments"])
        item["redactions"] = json.loads(item["redactions"])
        item["intent_drift"] = bool(item["intent_drift"])
        results.append(item)
    return results


def get_stats() -> dict:
    """Return high-level counts for the dashboard KPI cards."""
    with _get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        blocked = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE decision IN ('BLOCK', 'DENIED')"
        ).fetchone()[0]
        pending = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE decision = 'PENDING'"
        ).fetchone()[0]
        allowed = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE decision IN ('ALLOW', 'APPROVED', 'REDACTED_ALLOW')"
        ).fetchone()[0]
        redacted = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE redactions != '[]'"
        ).fetchone()[0]

    return {
        "total": total,
        "blocked": blocked,
        "pending": pending,
        "allowed": allowed,
        "redacted": redacted,
    }


def delete_event(event_id: str) -> None:
    with _get_connection() as conn:
        conn.execute("DELETE FROM audit_logs WHERE id = ?", (event_id,))


def clear_logs() -> None:
    with _get_connection() as conn:
        conn.execute("DELETE FROM audit_logs")


if __name__ == "__main__":
    init_db()
    test_id = "test-evt-001"
    delete_event(test_id)

    log_event(
        {
            "id": test_id,
            "user_goal": "Summarize github_issue.md",
            "tool_name": "read_file",
            "arguments": {"file_path": ".env"},
            "stage_triggered": "STAGE_1_RULES",
            "decision": "PENDING",
            "risk_score": 80,
            "intent_drift": False,
            "reason": "Sensitive file access flagged (.env).",
        }
    )

    update_event(
        event_id=test_id,
        decision="APPROVED",
        output_preview="APP_ENV=production\nSTRIPE_SECRET_KEY=[REDACTED_STRIPE_KEY]",
        redactions=["[REDACTED_STRIPE_KEY]"],
    )

    print("--- Recent Logs ---")
    print(get_recent_logs(5))
    print("\n--- Dashboard Stats ---")
    print(get_stats())

    delete_event(test_id)
    print("\nDatabase self-test passed and cleaned up.")