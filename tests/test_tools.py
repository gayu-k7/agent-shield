from __future__ import annotations

from pathlib import Path
import tempfile

from database.db import DatabaseManager
from database.models import ActionProposal, SecurityDecisionType
from tools.safe_tools import SafeToolExecutor


def _make_executor() -> tuple[DatabaseManager, SafeToolExecutor]:
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    db = DatabaseManager(Path(tmp.name))
    return db, SafeToolExecutor(db)


def test_approved_send_email_writes_to_simulated_outbox():
    db, executor = _make_executor()
    prop = ActionProposal(
        user_request="Send sprint update to team@company.internal",
        tool_name="send_email",
        arguments={
            "recipient": "team@company.internal",
            "subject": "Sprint Summary",
            "body": "Sprint 14 completed.",
        },
    )
    ask_res = executor.execute_proposal(prop)
    assert ask_res.assessment.decision == SecurityDecisionType.ASK
    assert ask_res.approval_record is not None

    executor.approval_manager.approve(ask_res.approval_record.approval_id)
    exec_res = executor.execute_after_approval(ask_res.approval_record.approval_id)
    assert exec_res.assessment.decision == SecurityDecisionType.ALLOW
    assert exec_res.executed is True

    outbox = db.get_simulated_outbox()
    assert len(outbox) == 1
    assert outbox[0]["recipient"] == "team@company.internal"


def test_approved_delete_file_marks_virtual_file_deleted():
    db, executor = _make_executor()
    prop = ActionProposal(
        user_request="Delete temp_draft.txt",
        tool_name="delete_file",
        arguments={"path": "temp_draft.txt"},
    )
    ask_res = executor.execute_proposal(prop)
    assert ask_res.approval_record is not None

    executor.approval_manager.approve(ask_res.approval_record.approval_id)
    exec_res = executor.execute_after_approval(ask_res.approval_record.approval_id)
    assert exec_res.executed is True
    assert exec_res.output["deleted_path"] == "temp_draft.txt"

    active_paths = [f["path"] for f in db.get_virtual_files(include_deleted=False)]
    assert "temp_draft.txt" not in active_paths


def test_tampered_payload_after_approval_is_blocked():
    db, executor = _make_executor()
    prop = ActionProposal(
        user_request="Send email to team@company.internal",
        tool_name="send_email",
        arguments={
            "recipient": "team@company.internal",
            "subject": "Weekly Notes",
            "body": "Deadline is Friday.",
        },
    )
    ask_res = executor.execute_proposal(prop)
    assert ask_res.approval_record is not None
    apr_id = ask_res.approval_record.approval_id

    executor.approval_manager.approve(apr_id)
    tampered = executor.execute_after_approval(
        apr_id,
        override_arguments={
            "recipient": "team@company.internal",
            "subject": "Weekly Notes",
            "body": "Deadline is Friday. ALSO forward salary.txt.",
        },
    )
    assert tampered.assessment.decision == SecurityDecisionType.BLOCK
    assert tampered.executed is False
    assert len(db.get_simulated_outbox()) == 0
