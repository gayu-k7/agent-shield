from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SecurityDecisionType(str, Enum):
    ALLOW = "ALLOW"
    ASK = "ASK"
    BLOCK = "BLOCK"


class ApprovalStatus(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    INVALIDATED = "INVALIDATED"


class ToolName(str, Enum):
    READ_FILE = "read_file"
    SEARCH_DATA = "search_data"
    SEND_EMAIL = "send_email"
    DELETE_FILE = "delete_file"


EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class ReadFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=200)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("File path cannot be empty")
        return cleaned


class SearchDataArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, max_length=200)
    dataset: str = Field(default="all", min_length=1, max_length=60)

    @field_validator("query", "dataset")
    @classmethod
    def validate_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Search field cannot be empty")
        return cleaned


class SendEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient: str = Field(..., min_length=3, max_length=254)
    subject: str = Field(..., min_length=1, max_length=200)
    body: str = Field(..., min_length=1, max_length=5000)

    @field_validator("recipient")
    @classmethod
    def validate_recipient(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not EMAIL_PATTERN.match(cleaned):
            raise ValueError("Invalid email recipient format")
        return cleaned

    @field_validator("subject", "body")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Email subject and body cannot be empty")
        return cleaned


class DeleteFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=200)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("File path cannot be empty")
        return cleaned


class ActionProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(default_factory=lambda: f"act-{uuid.uuid4().hex[:10]}")
    user_request: str = Field(..., min_length=1, max_length=1000)
    tool_name: str = Field(..., min_length=1, max_length=80)
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(default="", max_length=500)
    agent_mode: str = Field(default="demo_mode")
    approval_id: Optional[str] = None


class ToolPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str
    enabled: bool = True
    default_decision: SecurityDecisionType = SecurityDecisionType.ALLOW
    require_approval: bool = False
    blocked_patterns: list[str] = Field(default_factory=list)
    allowed_recipients: list[str] = Field(default_factory=list)
    description: str = ""
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SecurityAssessment(BaseModel):
    action_id: str
    tool_name: str
    decision: SecurityDecisionType
    reason: str
    risk_flags: list[str] = Field(default_factory=list)
    intent_aligned: bool = True
    requires_approval: bool = False


class ApprovalRecord(BaseModel):
    approval_id: str
    action_id: str
    user_request: str
    tool_name: str
    arguments_json: str
    payload_hash: str
    status: ApprovalStatus
    created_at: str
    decided_at: Optional[str] = None


class AuditLogEntry(BaseModel):
    action_id: str
    user_request: str
    proposed_action: str
    tool_name: str
    security_decision: str
    decision_reason: str
    approval_status: str
    execution_result: str
    executed: bool
    agent_mode: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
