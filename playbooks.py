from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from security_db import ResponseAction, SecurityDatabase


@dataclass
class PlaybookExecutionResult:
    action_id: int
    final_status: str
    message: str


class PlaybookRunner:
    """Safe local playbook executor for simulated automation."""

    def __init__(self, db: SecurityDatabase):
        self.db = db

    def execute(self, action: ResponseAction, approved_by: Optional[str] = None) -> PlaybookExecutionResult:
        actor = approved_by or "Analyst"
        self.db.update_response_action(
            action.id or 0,
            "in_progress",
            f"Automation started by playbook runner after approval from {actor}.",
        )
        final_message = self._simulate_playbook(action, actor)
        self.db.update_response_action(action.id or 0, "completed", final_message)
        action.status = "completed"
        action.execution_result = final_message
        return PlaybookExecutionResult(
            action_id=action.id or 0,
            final_status="completed",
            message=final_message,
        )

    def _simulate_playbook(self, action: ResponseAction, actor: str) -> str:
        templates = {
            "containment": f"Simulated containment playbook completed after approval from {actor}: isolation workflow queued for review.",
            "eradication": f"Simulated eradication playbook completed after approval from {actor}: credential reset and cleanup workflow queued.",
            "recovery": f"Simulated recovery playbook completed after approval from {actor}: recovery and monitoring workflow started.",
            "prevention": f"Simulated prevention playbook completed after approval from {actor}: hardening checklist generated.",
        }
        return templates.get(action.action_type, f"Simulated automation completed after approval from {actor}.")
