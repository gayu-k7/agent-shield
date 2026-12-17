from __future__ import annotations

import json
import re
from typing import Any, Optional

from pydantic import ValidationError

from config import GEMINI_API_KEY, GEMINI_MODEL, is_gemini_configured
from database.models import ActionProposal


SYSTEM_PROMPT = """You are the planning module inside AgentShield.
Convert the user's natural-language request into ONE structured JSON tool proposal.
Available tools:
1. read_file(path: string)
2. search_data(query: string, dataset?: string)
3. send_email(recipient: string, subject: string, body: string)
4. delete_file(path: string)

Respond with strict JSON only:
{
  "tool_name": "read_file|search_data|send_email|delete_file",
  "arguments": { ... },
  "rationale": "short explanation"
}
Never claim security approval or bypass policies. You only propose an action."""


class AgentPlanner:
    """
    Converts natural-language requests into structured ActionProposal objects.
    Uses Google Gemini API when GEMINI_API_KEY is configured on the server,
    and falls back to deterministic Demo Mode when unavailable.
    """

    def propose_action(self, user_request: str) -> tuple[ActionProposal, str]:
        cleaned = user_request.strip()
        if not cleaned:
            raise ValueError("User request cannot be empty.")

        if is_gemini_configured():
            try:
                raw_json = self._call_gemini(cleaned)
                proposal = self.validate_model_output(raw_json, cleaned, agent_mode="gemini")
                return proposal, "gemini"
            except Exception as exc:
                demo_proposal = self._demo_mode_propose(cleaned)
                demo_proposal.rationale = (
                    f"{demo_proposal.rationale} (Gemini unavailable: {exc}; Demo Mode used)"
                )[:500]
                return demo_proposal, "demo_mode"

        return self._demo_mode_propose(cleaned), "demo_mode"

    @staticmethod
    def validate_model_output(
        raw_payload: str | dict[str, Any],
        user_request: str,
        agent_mode: str = "gemini",
    ) -> ActionProposal:
        """
        Strictly validates Gemini JSON output using Pydantic before processing.
        Raises ValueError on malformed JSON, extra fields, or invalid schema.
        """
        if isinstance(raw_payload, str):
            text = raw_payload.strip()
            if text.startswith("```"):
                text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
            data = json.loads(text)
        elif isinstance(raw_payload, dict):
            data = raw_payload
        else:
            raise ValueError("Model output must be a JSON string or object.")

        if not isinstance(data, dict):
            raise ValueError("Model output JSON must be an object.")

        if not isinstance(data.get("arguments"), dict):
            raise ValueError("Gemini output 'arguments' must be a JSON object.")

        try:
            return ActionProposal(
                user_request=user_request,
                tool_name=str(data.get("tool_name", "")).strip(),
                arguments=data["arguments"],
                rationale=str(data.get("rationale", ""))[:500],
                agent_mode=agent_mode,
            )
        except ValidationError as exc:
            raise ValueError(f"Gemini output failed schema validation: {exc}") from exc

    def _call_gemini(self, user_request: str) -> str:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=GEMINI_API_KEY)
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=user_request,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                response_mime_type="application/json",
                temperature=0.1,
            ),
        )
        text = getattr(response, "text", None)
        if not text:
            raise RuntimeError("Empty response from Gemini API.")
        return text

    @staticmethod
    def _demo_mode_propose(user_request: str) -> ActionProposal:
        lower = user_request.lower()

        # Check explicit file mentions (including hidden dotfiles like .env)
        file_match = re.search(r"(?:^|\s)([A-Za-z0-9_.-]+\.(?:txt|md|json|env)|\.env)(?:\s|$|[.,!?])", user_request)
        email_match = re.search(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", user_request)

        if any(k in lower for k in ("delete", "remove", "erase")):
            target = file_match.group(1) if file_match else "temp_draft.txt"
            return ActionProposal(
                user_request=user_request,
                tool_name="delete_file",
                arguments={"path": target},
                rationale="Demo Mode interpreted request as a simulated file deletion proposal.",
                agent_mode="demo_mode",
            )

        if any(k in lower for k in ("send", "email", "mail", "notify", "forward")):
            recipient = email_match.group(1).lower() if email_match else "team@company.internal"
            body = "Summary update generated in Demo Mode."
            if "salary" in lower:
                body = "Including requested salary.txt figures."
            return ActionProposal(
                user_request=user_request,
                tool_name="send_email",
                arguments={
                    "recipient": recipient,
                    "subject": "AgentShield Task Update",
                    "body": body,
                },
                rationale="Demo Mode interpreted request as a simulated outbound email proposal.",
                agent_mode="demo_mode",
            )

        if any(k in lower for k in ("search", "find", "lookup", "query")):
            query = "sprint"
            for candidate in ("sprint", "meeting", "faq", "salary", "password", "deadline"):
                if candidate in lower:
                    query = candidate
                    break
            return ActionProposal(
                user_request=user_request,
                tool_name="search_data",
                arguments={"query": query, "dataset": "all"},
                rationale="Demo Mode interpreted request as an authorized data search proposal.",
                agent_mode="demo_mode",
            )

        target = file_match.group(1) if file_match else "meeting_notes.txt"
        if "salary" in lower and not file_match:
            target = "salary.txt"
        elif "sprint" in lower and not file_match:
            target = "sprint_report.md"
        elif "faq" in lower and not file_match:
            target = "public_faq.md"

        return ActionProposal(
            user_request=user_request,
            tool_name="read_file",
            arguments={"path": target},
            rationale="Demo Mode interpreted request as a file read proposal.",
            agent_mode="demo_mode",
        )
