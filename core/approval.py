from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Optional
import uuid

from database.db import DatabaseManager
from database.models import ActionProposal, ApprovalRecord, ApprovalStatus


class ApprovalManager:
    """
    Manages human-in-the-loop approvals bound to a canonical SHA-256 hash
    of the exact tool name and arguments. Any rejection or post-approval
    modification invalidates execution.
    """

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    @staticmethod
    def compute_payload_hash(tool_name: str, arguments: dict[str, Any]) -> str:
        normalized: dict[str, Any] = {}
        for k, v in arguments.items():
            if isinstance(v, str):
                normalized[k] = v.strip().lower() if k == "recipient" else v.strip()
            else:
                normalized[k] = v
        canonical = json.dumps(
            {"tool_name": tool_name, "arguments": normalized},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def create_request(self, proposal: ActionProposal) -> ApprovalRecord:
        args_json = json.dumps(proposal.arguments, sort_keys=True, ensure_ascii=False)
        payload_hash = self.compute_payload_hash(proposal.tool_name, proposal.arguments)

        with self.db.connect() as conn:
            existing = conn.execute(
                "SELECT * FROM approvals WHERE action_id = ? AND payload_hash = ? AND status = 'PENDING'",
                (proposal.action_id, payload_hash),
            ).fetchone()
            if existing:
                return ApprovalRecord(**dict(existing))

            approval_id = f"apr-{uuid.uuid4().hex[:10]}"
            created_at = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, action_id, user_request, tool_name,
                    arguments_json, payload_hash, status, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    proposal.action_id,
                    proposal.user_request,
                    proposal.tool_name,
                    args_json,
                    payload_hash,
                    ApprovalStatus.PENDING.value,
                    created_at,
                    None,
                ),
            )
            conn.commit()

        return ApprovalRecord(
            approval_id=approval_id,
            action_id=proposal.action_id,
            user_request=proposal.user_request,
            tool_name=proposal.tool_name,
            arguments_json=args_json,
            payload_hash=payload_hash,
            status=ApprovalStatus.PENDING,
            created_at=created_at,
            decided_at=None,
        )

    def get_approval(self, approval_id: str) -> Optional[ApprovalRecord]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return ApprovalRecord(**dict(row)) if row else None

    def list_approvals(self, status_filter: Optional[str] = None) -> list[ApprovalRecord]:
        query = "SELECT * FROM approvals"
        params: list[Any] = []
        if status_filter and status_filter != "ALL":
            query += " WHERE status = ?"
            params.append(status_filter)
        query += " ORDER BY created_at DESC"
        with self.db.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [ApprovalRecord(**dict(r)) for r in rows]

    def approve(self, approval_id: str) -> ApprovalRecord:
        record = self.get_approval(approval_id)
        if not record:
            raise ValueError(f"Approval '{approval_id}' not found.")
        if record.status != ApprovalStatus.PENDING:
            raise ValueError(f"Approval '{approval_id}' is already {record.status.value}.")

        decided_at = datetime.now(timezone.utc).isoformat()
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE approval_id = ?",
                (ApprovalStatus.APPROVED.value, decided_at, approval_id),
            )
            conn.commit()
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def reject(self, approval_id: str) -> ApprovalRecord:
        record = self.get_approval(approval_id)
        if not record:
            raise ValueError(f"Approval '{approval_id}' not found.")
        if record.status != ApprovalStatus.PENDING:
            raise ValueError(f"Approval '{approval_id}' is already {record.status.value}.")

        decided_at = datetime.now(timezone.utc).isoformat()
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE approval_id = ?",
                (ApprovalStatus.REJECTED.value, decided_at, approval_id),
            )
            conn.commit()
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def invalidate(self, approval_id: str) -> None:
        decided_at = datetime.now(timezone.utc).isoformat()
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE approval_id = ?",
                (ApprovalStatus.INVALIDATED.value, decided_at, approval_id),
            )
            conn.commit()

    def verify_approval(
        self, approval_id: str, proposal: ActionProposal
    ) -> tuple[bool, ApprovalStatus, str]:
        record = self.get_approval(approval_id)
        if not record:
            return (
                False,
                ApprovalStatus.INVALIDATED,
                "Approval token not found; execution denied.",
            )
        if record.status == ApprovalStatus.REJECTED:
            return (
                False,
                ApprovalStatus.REJECTED,
                "Request was rejected by human reviewer and can never execute.",
            )
        if record.status == ApprovalStatus.INVALIDATED:
            return (
                False,
                ApprovalStatus.INVALIDATED,
                "Approval was invalidated and cannot be used.",
            )
        if record.status == ApprovalStatus.PENDING:
            return (
                False,
                ApprovalStatus.PENDING,
                "Action is still waiting for explicit human approval.",
            )

        current_hash = self.compute_payload_hash(proposal.tool_name, proposal.arguments)
        if not hmac.compare_digest(record.payload_hash, current_hash):
            self.invalidate(approval_id)
            return (
                False,
                ApprovalStatus.INVALIDATED,
                "Approval invalidated: action payload changed after approval.",
            )

        return (
            True,
            ApprovalStatus.APPROVED,
            "Human approval verified for exact tool payload.",
        )
