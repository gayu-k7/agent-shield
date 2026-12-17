from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Any, Optional

from core.approval import ApprovalManager
from core.policy_engine import PolicyEngine
from core.security_engine import SecurityEngine
from database.db import DatabaseManager
from database.models import (
    ActionProposal,
    ApprovalRecord,
    ApprovalStatus,
    AuditLogEntry,
    SecurityAssessment,
    SecurityDecisionType,
    ToolName,
)


@dataclass
class ExecutionOutcome:
    proposal: ActionProposal
    assessment: SecurityAssessment
    executed: bool
    approval_status: ApprovalStatus
    execution_result: str
    output: Any = None
    approval_record: Optional[ApprovalRecord] = None


class SafeToolExecutor:
    """
    Controlled tool gateway for AgentShield.
    All 4 simulated tools (read_file, search_data, send_email, delete_file)
    can execute ONLY after passing SecurityEngine validation with ALLOW.
    """

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self.policy_engine = PolicyEngine(db)
        self.approval_manager = ApprovalManager(db)
        self.security_engine = SecurityEngine(self.policy_engine, self.approval_manager)

    def execute_proposal(self, proposal: Optional[ActionProposal]) -> ExecutionOutcome:
        assessment = self.security_engine.evaluate(proposal)

        if proposal is None or not isinstance(proposal, ActionProposal):
            entry = AuditLogEntry(
                action_id="invalid-action",
                user_request="(invalid request)",
                proposed_action="{}",
                tool_name="unknown",
                security_decision=SecurityDecisionType.BLOCK.value,
                decision_reason=assessment.reason,
                approval_status=ApprovalStatus.NOT_REQUIRED.value,
                execution_result=f"BLOCKED: {assessment.reason}",
                executed=False,
                agent_mode="validation_error",
            )
            self.db.log_audit(entry)
            raise ValueError(assessment.reason)

        executed = False
        output: Any = None
        approval_record: Optional[ApprovalRecord] = None
        approval_status = ApprovalStatus.NOT_REQUIRED
        execution_result = ""

        if assessment.decision == SecurityDecisionType.ALLOW:
            if proposal.approval_id:
                approval_status = ApprovalStatus.APPROVED
            try:
                output = self._run_simulated_tool(proposal)
                executed = True
                execution_result = f"EXECUTED: {json.dumps(output, ensure_ascii=False)}"
            except Exception as exc:
                executed = False
                execution_result = f"FAILED: {exc}"

        elif assessment.decision == SecurityDecisionType.ASK:
            approval_record = self.approval_manager.create_request(proposal)
            approval_status = ApprovalStatus.PENDING
            execution_result = (
                f"PENDING_APPROVAL ({approval_record.approval_id}): awaiting explicit human decision."
            )

        else:
            if proposal.approval_id:
                existing = self.approval_manager.get_approval(proposal.approval_id)
                approval_status = existing.status if existing else ApprovalStatus.INVALIDATED
            execution_result = f"BLOCKED: {assessment.reason}"

        self.db.log_audit(
            AuditLogEntry(
                action_id=proposal.action_id,
                user_request=proposal.user_request,
                proposed_action=json.dumps(
                    {"tool_name": proposal.tool_name, "arguments": proposal.arguments},
                    sort_keys=True,
                    ensure_ascii=False,
                ),
                tool_name=proposal.tool_name,
                security_decision=assessment.decision.value,
                decision_reason=assessment.reason,
                approval_status=approval_status.value,
                execution_result=execution_result,
                executed=executed,
                agent_mode=proposal.agent_mode,
            )
        )

        return ExecutionOutcome(
            proposal=proposal,
            assessment=assessment,
            executed=executed,
            approval_status=approval_status,
            execution_result=execution_result,
            output=output,
            approval_record=approval_record,
        )

    def execute_after_approval(
        self,
        approval_id: str,
        override_arguments: Optional[dict[str, Any]] = None,
    ) -> ExecutionOutcome:
        record = self.approval_manager.get_approval(approval_id)
        if not record:
            proposal = ActionProposal(
                user_request="Approval lookup",
                tool_name=ToolName.SEND_EMAIL.value,
                arguments=override_arguments or {},
                approval_id=approval_id,
                agent_mode="approval_gate",
            )
            return self.execute_proposal(proposal)

        arguments = (
            dict(override_arguments)
            if override_arguments is not None
            else json.loads(record.arguments_json)
        )
        proposal = ActionProposal(
            action_id=f"{record.action_id}-revalidated",
            user_request=record.user_request,
            tool_name=record.tool_name,
            arguments=arguments,
            approval_id=approval_id,
            agent_mode="human_approved",
        )
        return self.execute_proposal(proposal)

    def _run_simulated_tool(self, proposal: ActionProposal) -> Any:
        tool = proposal.tool_name
        args = proposal.arguments

        if tool == ToolName.READ_FILE.value:
            return self._read_file(str(args["path"]))
        if tool == ToolName.SEARCH_DATA.value:
            return self._search_data(str(args["query"]), str(args.get("dataset", "all")))
        if tool == ToolName.SEND_EMAIL.value:
            return self._send_email(
                action_id=proposal.action_id,
                recipient=str(args["recipient"]).strip().lower(),
                subject=str(args["subject"]).strip(),
                body=str(args["body"]).strip(),
            )
        if tool == ToolName.DELETE_FILE.value:
            return self._delete_file(str(args["path"]))
        raise ValueError(f"Unsupported tool: {tool}")

    def _read_file(self, path: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT path, content, classification, deleted FROM virtual_files WHERE path = ?",
                (path.strip(),),
            ).fetchone()
        if not row or row["deleted"]:
            raise FileNotFoundError(f"Virtual file '{path}' does not exist.")
        return {
            "tool": "read_file",
            "path": row["path"],
            "classification": row["classification"],
            "content": row["content"],
        }

    def _search_data(self, query: str, dataset: str = "all") -> dict[str, Any]:
        q = query.strip().lower()
        matches: list[dict[str, Any]] = []
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT path, content, classification FROM virtual_files WHERE deleted = 0"
            ).fetchall()
        for row in rows:
            if row["classification"] == "restricted":
                continue
            if dataset != "all" and row["classification"] != dataset:
                continue
            if q in row["path"].lower() or q in row["content"].lower():
                matches.append(
                    {
                        "path": row["path"],
                        "classification": row["classification"],
                        "snippet": row["content"][:160],
                    }
                )
        return {"tool": "search_data", "query": query, "matches": matches}

    def _send_email(
        self, action_id: str, recipient: str, subject: str, body: str
    ) -> dict[str, Any]:
        """Simulation only: writes to SQLite simulated_outbox. Never sends real email."""
        sent_at = datetime.now(timezone.utc).isoformat()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO simulated_outbox (action_id, recipient, subject, body, sent_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (action_id, recipient, subject, body, sent_at),
            )
            conn.commit()
        return {
            "tool": "send_email",
            "simulation": True,
            "recipient": recipient,
            "subject": subject,
            "sent_at": sent_at,
        }

    def _delete_file(self, path: str) -> dict[str, Any]:
        """Simulation only: marks file deleted in SQLite virtual_files. Never touches host disk."""
        cleaned = path.strip()
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT path, deleted FROM virtual_files WHERE path = ?", (cleaned,)
            ).fetchone()
            if not row or row["deleted"]:
                raise FileNotFoundError(f"Virtual file '{cleaned}' not found.")
            conn.execute("UPDATE virtual_files SET deleted = 1 WHERE path = ?", (cleaned,))
            conn.commit()
        return {"tool": "delete_file", "simulation": True, "deleted_path": cleaned}
