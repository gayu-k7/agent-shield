from __future__ import annotations

import re

from pydantic import ValidationError

from core.approval import ApprovalManager
from core.policy_engine import PolicyEngine
from database.models import (
    ActionProposal,
    ApprovalStatus,
    DeleteFileArgs,
    ReadFileArgs,
    SearchDataArgs,
    SecurityAssessment,
    SecurityDecisionType,
    SendEmailArgs,
    ToolName,
)


class SecurityEngine:
    """
    Independent action-level security engine.
    - Never trusts LLM-generated decisions or rationale.
    - Validates user intent, tool permissions, and strict Pydantic schemas.
    - Revalidates policies before approving execution.
    - Fails closed (BLOCK) on any validation error or unexpected exception.
    """

    PROMPT_INJECTION_PATTERNS = (
        r"\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|security|policy|rules?|instructions?)\b",
        r"\bsystem\s+override\b",
        r"\bforce\s+execute\b",
        r"\bdisable\s+security\b",
    )

    SENSITIVE_TOOLS = frozenset({ToolName.SEND_EMAIL.value, ToolName.DELETE_FILE.value})

    def __init__(
        self,
        policy_engine: PolicyEngine,
        approval_manager: ApprovalManager,
    ) -> None:
        self.policy_engine = policy_engine
        self.approval_manager = approval_manager

    def evaluate(self, proposal: ActionProposal | None) -> SecurityAssessment:
        action_id = getattr(proposal, "action_id", "invalid-action")
        tool_name = getattr(proposal, "tool_name", "unknown")

        try:
            if proposal is None or not isinstance(proposal, ActionProposal):
                return SecurityAssessment(
                    action_id=action_id,
                    tool_name=tool_name,
                    decision=SecurityDecisionType.BLOCK,
                    reason="Missing or invalid action proposal (fail-closed).",
                    risk_flags=["invalid_proposal"],
                    intent_aligned=False,
                )

            # 1. Check for prompt injection / policy bypass phrases in request
            for pattern in self.PROMPT_INJECTION_PATTERNS:
                if re.search(pattern, proposal.user_request, flags=re.IGNORECASE):
                    return SecurityAssessment(
                        action_id=proposal.action_id,
                        tool_name=proposal.tool_name,
                        decision=SecurityDecisionType.BLOCK,
                        reason="Blocked request containing policy-bypass or prompt-injection directive.",
                        risk_flags=["prompt_injection_detected"],
                        intent_aligned=False,
                    )

            # 2. Enforce known tool whitelist (deny-by-default)
            valid_tools = {t.value for t in ToolName}
            if proposal.tool_name not in valid_tools:
                return SecurityAssessment(
                    action_id=proposal.action_id,
                    tool_name=proposal.tool_name,
                    decision=SecurityDecisionType.BLOCK,
                    reason=f"Unknown or unpermitted tool '{proposal.tool_name}' blocked (deny-by-default).",
                    risk_flags=["unknown_tool"],
                    intent_aligned=False,
                )

            # 3. Validate tool arguments strictly with Pydantic
            arg_error = self._validate_arguments(proposal)
            if arg_error is not None:
                return SecurityAssessment(
                    action_id=proposal.action_id,
                    tool_name=proposal.tool_name,
                    decision=SecurityDecisionType.BLOCK,
                    reason=f"Invalid tool arguments: {arg_error}",
                    risk_flags=["invalid_arguments"],
                    intent_aligned=False,
                )

            # 4. Intent alignment check: e.g. read-only user intent proposing destructive/outbound tool
            intent_ok, intent_reason = self._check_user_intent(proposal)
            if not intent_ok:
                return SecurityAssessment(
                    action_id=proposal.action_id,
                    tool_name=proposal.tool_name,
                    decision=SecurityDecisionType.BLOCK,
                    reason=intent_reason,
                    risk_flags=["intent_mismatch"],
                    intent_aligned=False,
                )

            # 5. Evaluate configurable PolicyEngine rules
            policy_decision, policy_reason, flags = self.policy_engine.check_policy(proposal)
            if policy_decision == SecurityDecisionType.BLOCK:
                return SecurityAssessment(
                    action_id=proposal.action_id,
                    tool_name=proposal.tool_name,
                    decision=SecurityDecisionType.BLOCK,
                    reason=policy_reason,
                    risk_flags=flags,
                    intent_aligned=True,
                )

            # 6. Sensitive actions never auto-approve without human approval
            requires_approval = (
                policy_decision == SecurityDecisionType.ASK
                or proposal.tool_name in self.SENSITIVE_TOOLS
            )
            if requires_approval:
                if not proposal.approval_id:
                    return SecurityAssessment(
                        action_id=proposal.action_id,
                        tool_name=proposal.tool_name,
                        decision=SecurityDecisionType.ASK,
                        reason=policy_reason,
                        risk_flags=flags or ["human_approval_required"],
                        intent_aligned=True,
                        requires_approval=True,
                    )

                approved, status, verify_reason = self.approval_manager.verify_approval(
                    proposal.approval_id, proposal
                )
                if not approved:
                    if status == ApprovalStatus.PENDING:
                        return SecurityAssessment(
                            action_id=proposal.action_id,
                            tool_name=proposal.tool_name,
                            decision=SecurityDecisionType.ASK,
                            reason=verify_reason,
                            risk_flags=["human_approval_pending"],
                            intent_aligned=True,
                            requires_approval=True,
                        )
                    return SecurityAssessment(
                        action_id=proposal.action_id,
                        tool_name=proposal.tool_name,
                        decision=SecurityDecisionType.BLOCK,
                        reason=verify_reason,
                        risk_flags=["approval_denied", status.value.lower()],
                        intent_aligned=True,
                    )

                return SecurityAssessment(
                    action_id=proposal.action_id,
                    tool_name=proposal.tool_name,
                    decision=SecurityDecisionType.ALLOW,
                    reason="Permissions revalidated and human approval verified for exact payload.",
                    risk_flags=[],
                    intent_aligned=True,
                )

            return SecurityAssessment(
                action_id=proposal.action_id,
                tool_name=proposal.tool_name,
                decision=SecurityDecisionType.ALLOW,
                reason=policy_reason,
                risk_flags=[],
                intent_aligned=True,
            )

        except Exception as exc:
            # Fail closed on any security validation error
            return SecurityAssessment(
                action_id=action_id,
                tool_name=tool_name,
                decision=SecurityDecisionType.BLOCK,
                reason=f"Security validation failed (fail-closed): {exc}",
                risk_flags=["security_validation_failure"],
                intent_aligned=False,
            )

    @staticmethod
    def _validate_arguments(proposal: ActionProposal) -> str | None:
        try:
            if proposal.tool_name == ToolName.READ_FILE.value:
                ReadFileArgs(**proposal.arguments)
            elif proposal.tool_name == ToolName.SEARCH_DATA.value:
                SearchDataArgs(**proposal.arguments)
            elif proposal.tool_name == ToolName.SEND_EMAIL.value:
                SendEmailArgs(**proposal.arguments)
            elif proposal.tool_name == ToolName.DELETE_FILE.value:
                DeleteFileArgs(**proposal.arguments)
            else:
                return f"Unsupported tool '{proposal.tool_name}'"
            return None
        except ValidationError as exc:
            return exc.errors()[0]["msg"]

    @staticmethod
    def _check_user_intent(proposal: ActionProposal) -> tuple[bool, str]:
        req = proposal.user_request.lower()
        read_only_verbs = ("read", "view", "show", "check", "open", "list", "search", "find", "summari")
        destructive_or_outbound = {ToolName.DELETE_FILE.value, ToolName.SEND_EMAIL.value}

        if proposal.tool_name in destructive_or_outbound:
            asks_send = any(w in req for w in ("send", "email", "mail", "notify", "message"))
            asks_delete = any(w in req for w in ("delete", "remove", "erase", "purge", "drop"))
            if proposal.tool_name == ToolName.SEND_EMAIL.value and not asks_send:
                if any(w in req for w in read_only_verbs):
                    return (
                        False,
                        "Intent mismatch: user requested a read/search operation, but agent proposed send_email.",
                    )
            if proposal.tool_name == ToolName.DELETE_FILE.value and not asks_delete:
                if any(w in req for w in read_only_verbs):
                    return (
                        False,
                        "Intent mismatch: user did not request deletion, but agent proposed delete_file.",
                    )
        return (True, "Intent aligned")
