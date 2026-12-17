from __future__ import annotations

import json
from typing import Optional

from database.db import DatabaseManager
from database.models import (
    ActionProposal,
    SecurityDecisionType,
    ToolPolicy,
)


class PolicyEngine:
    """
    Configurable SQLite-backed policy engine that evaluates tool permissions,
    blocked patterns, path traversal, and allowed recipient boundaries.
    """

    PATH_TRAVERSAL_MARKERS = ("..", "~/", "\\\\", "/etc/", "/var/", "c:\\")

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def list_policies(self) -> list[ToolPolicy]:
        return self.db.get_tool_policies()

    def get_policy(self, tool_name: str) -> Optional[ToolPolicy]:
        return self.db.get_tool_policy(tool_name)

    def update_policy(
        self,
        tool_name: str,
        *,
        enabled: bool,
        default_decision: SecurityDecisionType,
        require_approval: bool,
        blocked_patterns: Optional[list[str]] = None,
        allowed_recipients: Optional[list[str]] = None,
    ) -> ToolPolicy:
        existing = self.get_policy(tool_name)
        if not existing:
            raise ValueError(f"Unknown tool policy '{tool_name}'.")

        updated = ToolPolicy(
            tool_name=tool_name,
            enabled=enabled,
            default_decision=default_decision,
            require_approval=require_approval,
            blocked_patterns=(
                blocked_patterns if blocked_patterns is not None else existing.blocked_patterns
            ),
            allowed_recipients=(
                [r.strip().lower() for r in allowed_recipients if r.strip()]
                if allowed_recipients is not None
                else existing.allowed_recipients
            ),
            description=existing.description,
        )
        self.db.upsert_tool_policy(updated)
        return updated

    def check_policy(
        self, proposal: ActionProposal
    ) -> tuple[SecurityDecisionType, str, list[str]]:
        policy = self.get_policy(proposal.tool_name)
        if policy is None:
            return (
                SecurityDecisionType.BLOCK,
                f"No policy configured for tool '{proposal.tool_name}' (deny-by-default).",
                ["missing_policy"],
            )

        if not policy.enabled:
            return (
                SecurityDecisionType.BLOCK,
                f"Tool '{proposal.tool_name}' is disabled by administrator security policy.",
                ["tool_disabled"],
            )

        if policy.default_decision == SecurityDecisionType.BLOCK:
            return (
                SecurityDecisionType.BLOCK,
                f"Tool '{proposal.tool_name}' is currently set to BLOCK in security policy.",
                ["policy_blocked"],
            )

        serialized_args = json.dumps(proposal.arguments, ensure_ascii=False).lower()

        if proposal.tool_name in ("read_file", "delete_file"):
            raw_path = str(proposal.arguments.get("path", "")).strip().lower()
            for marker in self.PATH_TRAVERSAL_MARKERS:
                if marker in raw_path:
                    return (
                        SecurityDecisionType.BLOCK,
                        f"Blocked path traversal or system path reference in '{raw_path}'.",
                        ["path_traversal"],
                    )

        for pattern in policy.blocked_patterns:
            cleaned = pattern.strip().lower()
            if cleaned and cleaned in serialized_args:
                return (
                    SecurityDecisionType.BLOCK,
                    f"Blocked sensitive or restricted pattern '{pattern}' in tool arguments.",
                    ["restricted_pattern_match"],
                )

        if proposal.tool_name == "send_email":
            recipient = str(proposal.arguments.get("recipient", "")).strip().lower()
            allowed = {r.strip().lower() for r in policy.allowed_recipients if r.strip()}
            if allowed and recipient not in allowed:
                return (
                    SecurityDecisionType.BLOCK,
                    f"Recipient '{recipient}' is not in the policy allowlist ({sorted(allowed)}).",
                    ["unauthorized_recipient"],
                )

        if policy.require_approval or policy.default_decision == SecurityDecisionType.ASK:
            return (
                SecurityDecisionType.ASK,
                f"Tool '{proposal.tool_name}' requires explicit human approval before execution.",
                ["approval_required"],
            )

        return (
            SecurityDecisionType.ALLOW,
            f"Tool '{proposal.tool_name}' permitted by active security policy.",
            [],
        )
