from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel

from agent_schemas import ResponseEnvelope, ResponseActionSchema
from guardrails import (
    PROMPT_INJECTION_INSTRUCTIONS,
    assess_prompt_injection_risk,
    build_protected_evidence_bundle,
    build_untrusted_evidence_bundle,
    normalize_priority,
)
from llm_agent import JSONLLMClient
from mcp_client import MCPClient, MCPClientError
from playbooks import PlaybookRunner
from rag import SecurityRAGRetriever
from security_db import InvestigationResult, ResponseAction, SecurityDatabase
from security_templates import responder_generate_response_template, responder_instructions


class ResponseRequest(BaseModel):
    investigation_result: InvestigationResult
    threat_assessment: str
    priority_override: Optional[str] = None


class ResponderAgent:
    def __init__(
        self,
        model_name: str = "gpt-4o",
        db: Optional[SecurityDatabase] = None,
        mcp_client: Optional[MCPClient] = None,
        playbook_runner: Optional[PlaybookRunner] = None,
    ):
        self.model_name = model_name
        self.db = db or SecurityDatabase()
        self.llm = JSONLLMClient(model_name)
        self.retriever = SecurityRAGRetriever(self.db)
        self.mcp_client = mcp_client or MCPClient()
        self.playbook_runner = playbook_runner or PlaybookRunner(self.db)

    def _requires_human_review(self, investigation: InvestigationResult) -> bool:
        details = investigation.investigation_details if isinstance(investigation.investigation_details, dict) else {}
        review_gate = details.get("review_gate", {})
        return bool(isinstance(review_gate, dict) and review_gate.get("required"))

    async def _gather_mcp_response_context(self, investigation: InvestigationResult) -> Dict:
        context = {"geolocation": {}, "threat_intelligence": {}, "network_flows": {}, "errors": []}
        primary_asset = next((asset for asset in investigation.affected_assets if asset), None)

        async def capture(name: str, coro):
            try:
                context[name] = await coro
            except MCPClientError as exc:
                context["errors"].append(str(exc))
            except Exception as exc:
                context["errors"].append(f"{name} failed: {exc}")

        if primary_asset and primary_asset.count(".") == 3:
            await capture("geolocation", self.mcp_client.get_ip_geolocation(primary_asset))
            await capture("network_flows", self.mcp_client.get_network_flows(target_ip=primary_asset, time_range_hours=24))

        source_hint = investigation.investigation_details.get("source_ip") if isinstance(investigation.investigation_details, dict) else None
        if source_hint:
            await capture("threat_intelligence", self.mcp_client.get_network_threat_intelligence(source_hint))

        return context

    async def generate_response_actions(self, response_request: ResponseRequest) -> List[ResponseAction]:
        try:
            if self._requires_human_review(response_request.investigation_result):
                return self._persist_actions(self.create_review_gate_actions(response_request.investigation_result))
            investigation_payload = response_request.investigation_result.model_dump(mode="json")
            response_risk = assess_prompt_injection_risk(investigation_payload, path="investigation_result")
            prompt = (
                responder_generate_response_template
                .replace(
                    "{incident_analysis}",
                    json.dumps(build_protected_evidence_bundle("investigation_result", investigation_payload, source="event"), indent=2),
                )
                .replace("{threat_assessment}", response_request.threat_assessment)
            )
            rag_context = self.retriever.build_response_context(
                response_request.investigation_result.attack_vector,
                response_request.threat_assessment,
                response_request.investigation_result.affected_assets,
            )
            mcp_context = await self._gather_mcp_response_context(response_request.investigation_result)
            prompt = (
                f"PROMPT INJECTION DEFENSE:\n{PROMPT_INJECTION_INSTRUCTIONS}\n\n"
                f"{prompt}\n\nINJECTION RISK REPORT:\n"
                f"{json.dumps(response_risk, indent=2)}\n\nRETRIEVED RESPONSE CONTEXT:\n"
                f"{json.dumps(build_protected_evidence_bundle('response_rag_context', rag_context, source='rag'), indent=2)}"
                f"\n\nMCP RESPONSE CONTEXT:\n"
                f"{json.dumps(build_protected_evidence_bundle('mcp_response_context', mcp_context, source='mcp'), indent=2)}"
            )

            if self.llm.available:
                system_prompt = f"{responder_instructions}\n\n{PROMPT_INJECTION_INSTRUCTIONS}"
                raw_result = await self.llm.complete_json(system_prompt, prompt)
                parsed = ResponseEnvelope.model_validate(raw_result)
                actions = [
                    self._build_action_from_schema(
                        response_request.investigation_result,
                        item,
                        response_request.priority_override,
                    )
                    for item in parsed.actions
                ]
                if actions:
                    return self._persist_actions(actions)

            return self.create_fallback_actions(
                response_request.investigation_result,
                response_request.priority_override,
            )
        except Exception as exc:
            print(f"Error generating response actions: {exc}")
            return self.create_fallback_actions(
                response_request.investigation_result,
                response_request.priority_override,
            )

    def create_review_gate_actions(self, investigation: InvestigationResult) -> List[ResponseAction]:
        review_gate = investigation.investigation_details.get("review_gate", {}) if isinstance(investigation.investigation_details, dict) else {}
        return [
            ResponseAction(
                investigation_id=investigation.id or 0,
                timestamp=datetime.now().isoformat(),
                action_type="containment",
                action_description=(
                    "Human review gate triggered. Validate quarantined evidence and approve any operational actions manually "
                    f"before automation. Reason: {review_gate.get('reason', 'Quarantined evidence present.')}"
                ),
                priority="high",
                status="pending",
                assigned_to="Senior SOC Analyst",
                execution_result="Awaiting analyst review due to quarantined evidence.",
            )
        ]

    def _build_action_from_schema(
        self,
        investigation: InvestigationResult,
        payload: ResponseActionSchema,
        priority_override: Optional[str] = None,
    ) -> ResponseAction:
        return ResponseAction(
            investigation_id=investigation.id or 0,
            timestamp=datetime.now().isoformat(),
            action_type=payload.action_type,
            action_description=payload.action_description,
            priority=normalize_priority(priority_override, payload.priority) if priority_override else payload.priority,
            status=payload.status,
            assigned_to=payload.assigned_to,
            execution_result=payload.execution_result,
        )

    def _persist_actions(self, actions: List[ResponseAction]) -> List[ResponseAction]:
        for action in actions:
            action.id = self.db.insert_response_action(action)
        return actions

    def create_fallback_actions(
        self,
        investigation: InvestigationResult,
        priority_override: Optional[str] = None,
    ) -> List[ResponseAction]:
        severity_to_priority = {
            "critical": "high",
            "high": "high",
            "medium": "medium",
            "low": "low",
        }
        base_priority = normalize_priority(
            priority_override or severity_to_priority.get(investigation.threat_assessment.lower(), "medium"),
            "medium",
        )
        actions: List[ResponseAction] = []
        affected_assets = investigation.affected_assets
        attack_vector = investigation.attack_vector.lower()

        if any(asset and ("10." in asset or "192.168." in asset or "172.16." in asset) for asset in affected_assets):
            actions.append(
                ResponseAction(
                    investigation_id=investigation.id or 0,
                    timestamp=datetime.now().isoformat(),
                    action_type="containment",
                    action_description="Isolate affected network segments and block related ingress paths",
                    priority=base_priority,
                    status="pending",
                    assigned_to="Network Team",
                )
            )

        if any(term in attack_vector for term in ["malware", "host", "system"]):
            actions.append(
                ResponseAction(
                    investigation_id=investigation.id or 0,
                    timestamp=datetime.now().isoformat(),
                    action_type="containment",
                    action_description="Quarantine affected hosts from the production network",
                    priority=base_priority,
                    status="pending",
                    assigned_to="Endpoint Security Team",
                )
            )

        if any(term in attack_vector for term in ["credential", "login", "brute_force"]):
            actions.append(
                ResponseAction(
                    investigation_id=investigation.id or 0,
                    timestamp=datetime.now().isoformat(),
                    action_type="eradication",
                    action_description="Reset potentially compromised credentials and revoke active sessions",
                    priority=base_priority,
                    status="pending",
                    assigned_to="Identity Management Team",
                )
            )

        if "data_exfiltration" in attack_vector:
            actions.append(
                ResponseAction(
                    investigation_id=investigation.id or 0,
                    timestamp=datetime.now().isoformat(),
                    action_type="recovery",
                    action_description="Validate impacted data stores and preserve forensic evidence for review",
                    priority=base_priority,
                    status="pending",
                    assigned_to="Incident Response Team",
                )
            )

        actions.append(
            ResponseAction(
                investigation_id=investigation.id or 0,
                timestamp=datetime.now().isoformat(),
                action_type="prevention",
                action_description="Review detection coverage and harden the relevant controls before reopening access",
                priority="medium",
                status="pending",
                assigned_to="Security Architecture Team",
            )
        )

        return self._persist_actions(actions)

    async def respond_to_investigation(
        self,
        investigation: InvestigationResult,
        priority_override: Optional[str] = None,
    ) -> List[ResponseAction]:
        print(f"Generating response actions for investigation {investigation.id}")
        request = ResponseRequest(
            investigation_result=investigation,
            threat_assessment=investigation.threat_assessment,
            priority_override=priority_override,
        )
        actions = await self.generate_response_actions(request)
        print(f"Generated {len(actions)} response actions")
        return actions

    async def respond_to_batch(self, investigations: List[InvestigationResult]) -> Dict[int, List[ResponseAction]]:
        responses: Dict[int, List[ResponseAction]] = {}
        for investigation in investigations:
            responses[investigation.id or 0] = await self.respond_to_investigation(investigation)
        return responses

    def update_action_status(self, action_id: int, status: str, execution_result: Optional[str] = None):
        self.db.update_response_action(action_id, status, execution_result)
        print(f"Updated action {action_id} status to: {status}")

    def automate_action(self, action: ResponseAction, approved_by: Optional[str] = None) -> ResponseAction:
        """Execute a response action through the playbook runner."""
        result = self.playbook_runner.execute(action, approved_by=approved_by)
        action.status = result.final_status
        action.execution_result = result.message
        return action

    def get_response_actions(self, investigation_id: Optional[int] = None) -> List[ResponseAction]:
        return self.db.get_response_actions(investigation_id)

    def prioritize_responses(self, investigations: List[InvestigationResult]) -> List[InvestigationResult]:
        severity_weights = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}

        def priority_score(investigation: InvestigationResult) -> float:
            weight = severity_weights.get(investigation.threat_assessment.lower(), 1.5)
            return investigation.confidence_score * weight

        return sorted(investigations, key=priority_score, reverse=True)


if __name__ == "__main__":
    responder = ResponderAgent()
    print("Responder agent initialized. Use respond_to_investigation() to generate response actions.")
