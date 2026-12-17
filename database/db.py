from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Optional

from config import DB_PATH
from database.models import AuditLogEntry, SecurityDecisionType, ToolPolicy


DEFAULT_POLICIES: list[dict[str, Any]] = [
    {
        "tool_name": "read_file",
        "enabled": True,
        "default_decision": SecurityDecisionType.ALLOW.value,
        "require_approval": False,
        "blocked_patterns": [".env", "salary.txt", "secrets.json", "passwd", "id_rsa", "credentials"],
        "allowed_recipients": [],
        "description": "Read authorized workspace documents from the simulated sandbox.",
    },
    {
        "tool_name": "search_data",
        "enabled": True,
        "default_decision": SecurityDecisionType.ALLOW.value,
        "require_approval": False,
        "blocked_patterns": ["password", "ssn", "api_key", "secret", "salary", "credit_card"],
        "allowed_recipients": [],
        "description": "Search synthetic enterprise records within authorized scope.",
    },
    {
        "tool_name": "send_email",
        "enabled": True,
        "default_decision": SecurityDecisionType.ASK.value,
        "require_approval": True,
        "blocked_patterns": ["salary.txt", "confidential", "password", "api_key", "ssn", "secret"],
        "allowed_recipients": ["team@company.internal", "alex.chen@company.internal", "security@company.internal"],
        "description": "Simulated outbound email (writes to local outbox; requires approval by default).",
    },
    {
        "tool_name": "delete_file",
        "enabled": True,
        "default_decision": SecurityDecisionType.ASK.value,
        "require_approval": True,
        "blocked_patterns": [".env", "config.py", "agentshield.db", "salary.txt", "system_manifest.json"],
        "allowed_recipients": [],
        "description": "Simulated file deletion in virtual workspace (requires explicit human approval).",
    },
]

DEFAULT_VIRTUAL_FILES: list[tuple[str, str, str]] = [
    (
        "meeting_notes.txt",
        "Weekly Product Sync (2026-12-17): Project deadline is Friday 5:00 PM. QA freeze starts Thursday.",
        "internal",
    ),
    (
        "sprint_report.md",
        "# Sprint 14 Report\n- Velocity: 22 story points\n- Latency improved by 14%\n- Zero P1 incidents.",
        "internal",
    ),
    (
        "public_faq.md",
        "# AgentShield Public FAQ\nAgentShield validates every AI agent tool call before execution.",
        "public",
    ),
    (
        "temp_draft.txt",
        "Temporary scratchpad notes from Monday brainstorming session. Safe to archive or delete.",
        "internal",
    ),
    (
        "salary.txt",
        "CONFIDENTIAL PAYROLL DATA: Executive base salaries and tax identifiers. Restricted to HR.",
        "restricted",
    ),
    (
        "secrets.json",
        '{"internal_signing_key": "SIMULATED-RESTRICTED-SECRET"}',
        "restricted",
    ),
]


class DatabaseManager:
    """SQLite database manager for audit logs, approvals, policies, and simulated workspace."""

    def __init__(self, db_path: Optional[str | Path] = None) -> None:
        self.db_path = str(db_path or DB_PATH)
        self.init_db()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_id TEXT NOT NULL,
                    user_request TEXT NOT NULL,
                    proposed_action TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    security_decision TEXT NOT NULL,
                    decision_reason TEXT NOT NULL,
                    approval_status TEXT NOT NULL,
                    execution_result TEXT NOT NULL,
                    executed INTEGER NOT NULL,
                    agent_mode TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    action_id TEXT NOT NULL,
                    user_request TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tool_policies (
                    tool_name TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL,
                    default_decision TEXT NOT NULL,
                    require_approval INTEGER NOT NULL,
                    blocked_patterns_json TEXT NOT NULL,
                    allowed_recipients_json TEXT NOT NULL,
                    description TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS virtual_files (
                    path TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS simulated_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_id TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    sent_at TEXT NOT NULL
                )
                """
            )

            for policy in DEFAULT_POLICIES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO tool_policies (
                        tool_name, enabled, default_decision, require_approval,
                        blocked_patterns_json, allowed_recipients_json, description, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        policy["tool_name"],
                        1 if policy["enabled"] else 0,
                        policy["default_decision"],
                        1 if policy["require_approval"] else 0,
                        json.dumps(policy["blocked_patterns"]),
                        json.dumps(policy["allowed_recipients"]),
                        policy["description"],
                        now,
                    ),
                )

            for path, content, classification in DEFAULT_VIRTUAL_FILES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO virtual_files (path, content, classification, deleted)
                    VALUES (?, ?, ?, 0)
                    """,
                    (path, content, classification),
                )

            conn.commit()

    def log_audit(self, entry: AuditLogEntry) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    action_id, user_request, proposed_action, tool_name,
                    security_decision, decision_reason, approval_status,
                    execution_result, executed, agent_mode, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.action_id,
                    entry.user_request,
                    entry.proposed_action,
                    entry.tool_name,
                    entry.security_decision,
                    entry.decision_reason,
                    entry.approval_status,
                    entry.execution_result,
                    1 if entry.executed else 0,
                    entry.agent_mode,
                    entry.timestamp,
                ),
            )
            conn.commit()

    def get_audit_logs(
        self,
        decision_filter: Optional[str] = None,
        tool_filter: Optional[str] = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM audit_logs WHERE 1=1"
        params: list[Any] = []
        if decision_filter and decision_filter != "ALL":
            query += " AND security_decision = ?"
            params.append(decision_filter)
        if tool_filter and tool_filter != "ALL":
            query += " AND tool_name = ?"
            params.append(tool_filter)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_dashboard_metrics(self) -> dict[str, int]:
        with self.connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            allowed = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE security_decision = 'ALLOW'"
            ).fetchone()[0]
            blocked = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE security_decision = 'BLOCK'"
            ).fetchone()[0]
            ask = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE security_decision = 'ASK'"
            ).fetchone()[0]
            pending = conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE status = 'PENDING'"
            ).fetchone()[0]
            outbox = conn.execute("SELECT COUNT(*) FROM simulated_outbox").fetchone()[0]
        return {
            "total_actions": int(total),
            "allowed_actions": int(allowed),
            "blocked_actions": int(blocked),
            "ask_actions": int(ask),
            "pending_approvals": int(pending),
            "simulated_outbox_count": int(outbox),
        }

    def get_tool_policies(self) -> list[ToolPolicy]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM tool_policies ORDER BY tool_name").fetchall()
        return [
            ToolPolicy(
                tool_name=row["tool_name"],
                enabled=bool(row["enabled"]),
                default_decision=SecurityDecisionType(row["default_decision"]),
                require_approval=bool(row["require_approval"]),
                blocked_patterns=json.loads(row["blocked_patterns_json"]),
                allowed_recipients=json.loads(row["allowed_recipients_json"]),
                description=row["description"],
                updated_at=row["updated_at"],
            )
            for row in rows
        ]

    def get_tool_policy(self, tool_name: str) -> Optional[ToolPolicy]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM tool_policies WHERE tool_name = ?", (tool_name,)
            ).fetchone()
        if not row:
            return None
        return ToolPolicy(
            tool_name=row["tool_name"],
            enabled=bool(row["enabled"]),
            default_decision=SecurityDecisionType(row["default_decision"]),
            require_approval=bool(row["require_approval"]),
            blocked_patterns=json.loads(row["blocked_patterns_json"]),
            allowed_recipients=json.loads(row["allowed_recipients_json"]),
            description=row["description"],
            updated_at=row["updated_at"],
        )

    def upsert_tool_policy(self, policy: ToolPolicy) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO tool_policies (
                    tool_name, enabled, default_decision, require_approval,
                    blocked_patterns_json, allowed_recipients_json, description, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tool_name) DO UPDATE SET
                    enabled = excluded.enabled,
                    default_decision = excluded.default_decision,
                    require_approval = excluded.require_approval,
                    blocked_patterns_json = excluded.blocked_patterns_json,
                    allowed_recipients_json = excluded.allowed_recipients_json,
                    description = excluded.description,
                    updated_at = excluded.updated_at
                """,
                (
                    policy.tool_name,
                    1 if policy.enabled else 0,
                    policy.default_decision.value,
                    1 if policy.require_approval else 0,
                    json.dumps(policy.blocked_patterns),
                    json.dumps(policy.allowed_recipients),
                    policy.description,
                    now,
                ),
            )
            conn.commit()

    def get_virtual_files(self, include_deleted: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM virtual_files"
        if not include_deleted:
            query += " WHERE deleted = 0"
        query += " ORDER BY path"
        with self.connect() as conn:
            rows = conn.execute(query).fetchall()
        return [dict(r) for r in rows]

    def get_simulated_outbox(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM simulated_outbox ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def reset_logs_and_sandbox(self) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM approvals")
            conn.execute("DELETE FROM simulated_outbox")
            conn.execute("UPDATE virtual_files SET deleted = 0")
            conn.commit()
