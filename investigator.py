from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from agent_schemas import InvestigationAnalysisSchema, InvestigationEnvelope
from detector import DetectionResult
from guardrails import (
    PROMPT_INJECTION_INSTRUCTIONS,
    assess_prompt_injection_risk,
    build_protected_evidence_bundle,
    build_untrusted_evidence_bundle,
    clamp_text,
    normalize_severity,
)
from llm_agent import JSONLLMClient
from mcp_client import MCPClient, MCPClientError
from rag import SecurityRAGRetriever
from security_db import InvestigationResult, SecurityDatabase
from security_templates import investigator_analyze_incident_template, investigator_instructions


class InvestigationRequest(BaseModel):
    detection_result: DetectionResult
    additional_context: Optional[Dict] = Field(default_factory=dict)


class InvestigatorAgent:
    def __init__(
        self,
        model_name: str = "gpt-4o",
        db: Optional[SecurityDatabase] = None,
        mcp_client: Optional[MCPClient] = None,
    ):
        self.model_name = model_name
        self.db = db or SecurityDatabase()
        self.llm = JSONLLMClient(model_name)
        self.retriever = SecurityRAGRetriever(self.db)
        self.mcp_client = mcp_client or MCPClient()

    def _build_review_gate(self, evidence: Dict) -> Dict:
        risk = evidence.get("prompt_injection_risk", {}) or {}
        historical = evidence.get("historical_context", {}) or {}
        quarantined_docs = []
        for bucket in historical.values():
            if not isinstance(bucket, list):
                continue
            for item in bucket:
                if item.get("trust_score", 1.0) < 0.55 or item.get("prompt_injection_risk", 0.0) >= 0.45:
                    quarantined_docs.append(item.get("doc_id", "unknown"))
        required = bool(risk.get("blocked")) or len(quarantined_docs) >= 2
        return {
            "required": required,
            "reason": (
                "Human review required because quarantined or low-trust evidence materially influenced the investigation context."
                if required
                else "No elevated review gate triggered."
            ),
            "quarantined_doc_ids": quarantined_docs[:10],
            "evidence_risk_score": risk.get("highest_risk", 0.0),
        }

    def _build_evidence_plan(self, detection: DetectionResult) -> Dict[str, bool]:
        event_type = detection.event_type.lower()
        return {
            "recent_events": True,
            "source_ip_logs": bool(detection.source_ip),
            "target_ip_logs": bool(detection.target_ip),
            "event_type_logs": True,
            "threat_intel": bool(detection.source_ip),
            "geolocation": bool(detection.source_ip and "." in detection.source_ip),
            "network_flows": event_type in {"brute_force", "data_exfiltration", "suspicious_network", "privilege_escalation"},
            "network_anomalies": event_type in {"data_exfiltration", "suspicious_network", "privilege_escalation"},
        }

    async def _gather_mcp_context(self, detection: DetectionResult) -> Dict:
        plan = self._build_evidence_plan(detection)
        context = {
            "plan": plan,
            "recent_events": [],
            "source_ip_events": [],
            "target_ip_events": [],
            "event_type_events": [],
            "threat_intelligence": {},
            "geolocation": {},
            "network_flows": {},
            "network_anomalies": {},
            "errors": [],
        }

        async def capture(name: str, coro):
            try:
                context[name] = await coro
            except MCPClientError as exc:
                context["errors"].append(str(exc))
            except Exception as exc:  # pragma: no cover - defensive
                context["errors"].append(f"{name} failed: {exc}")

        if plan["recent_events"]:
            await capture("recent_events", self.mcp_client.get_recent_security_events(hours=24))
        if plan["source_ip_logs"]:
            await capture("source_ip_events", self.mcp_client.get_security_events_by_ip(detection.source_ip))
        if plan["target_ip_logs"] and detection.target_ip:
            await capture("target_ip_events", self.mcp_client.get_security_events_by_ip(detection.target_ip))
        if plan["event_type_logs"]:
            await capture("event_type_events", self.mcp_client.get_security_events_by_type(detection.event_type))
        if plan["threat_intel"]:
            await capture("threat_intelligence", self.mcp_client.get_network_threat_intelligence(detection.source_ip))
        if plan["geolocation"]:
            await capture("geolocation", self.mcp_client.get_ip_geolocation(detection.source_ip))
        if plan["network_flows"]:
            await capture(
                "network_flows",
                self.mcp_client.get_network_flows(
                    source_ip=detection.source_ip,
                    target_ip=detection.target_ip,
                    time_range_hours=24,
                ),
            )
        if plan["network_anomalies"]:
            await capture(
                "network_anomalies",
                self.mcp_client.analyze_network_anomalies(
                    source_ip=detection.source_ip,
                    target_ip=detection.target_ip,
                    time_range_hours=24,
                ),
            )

        return context

    async def gather_evidence(self, detection: DetectionResult) -> Dict:
        evidence = {
            "detection_details": detection.model_dump(mode="json"),
            "related_events": [],
            "threat_intelligence": {},
            "network_analysis": {},
            "timeline": [],
            "historical_context": {},
            "mcp_context": {},
            "prompt_injection_risk": {},
        }

        try:
            related_events = self.db.get_events_by_ip(detection.source_ip)
            if detection.target_ip:
                related_events.extend(self.db.get_events_by_ip(detection.target_ip))
            if detection.related_event_ids:
                known = {event.id for event in related_events if event.id}
                for event in self.db.get_events(limit=10000):
                    if event.id in detection.related_event_ids and event.id not in known:
                        related_events.append(event)

            deduped_events = []
            seen_ids = set()
            for event in related_events:
                event_id = event.id or f"{event.timestamp}:{event.source_ip}:{event.target_ip}"
                if event_id in seen_ids:
                    continue
                seen_ids.add(event_id)
                deduped_events.append(event)

            evidence["related_events"] = [event.model_dump(mode="json") for event in deduped_events]
            evidence["timeline"] = [
                {
                    "timestamp": event.timestamp,
                    "event_type": event.event_type.value,
                    "source_ip": event.source_ip,
                    "target_ip": event.target_ip,
                    "description": clamp_text(event.description, 180),
                }
                for event in sorted(deduped_events, key=lambda item: item.timestamp)
            ]

            evidence["mcp_context"] = await self._gather_mcp_context(detection)
            evidence["threat_intelligence"] = (
                evidence["mcp_context"].get("threat_intelligence")
                if evidence["mcp_context"].get("threat_intelligence")
                else {
                    "ip_address": detection.source_ip,
                    "threat_level": "unknown",
                    "threat_types": [],
                    "last_seen": None,
                    "confidence": 0.0,
                    "source": "mcp_unavailable",
                }
            )
            evidence["network_analysis"] = {
                "flows": evidence["mcp_context"].get("network_flows", {}),
                "anomalies": evidence["mcp_context"].get("network_anomalies", {}),
                "evidence_count": detection.evidence_count,
            }
            evidence["historical_context"] = self.retriever.build_investigation_context(
                detection.source_ip,
                detection.target_ip,
                detection.event_type,
                detection.related_event_ids,
            )
            evidence["prompt_injection_risk"] = assess_prompt_injection_risk(
                {
                    "detection_details": evidence["detection_details"],
                    "related_events": evidence["related_events"],
                    "timeline": evidence["timeline"],
                    "mcp_context": evidence["mcp_context"],
                },
                path="investigation_evidence",
            )
            evidence["review_gate"] = self._build_review_gate(evidence)
        except Exception as exc:
            print(f"Error gathering evidence: {exc}")
            evidence["error"] = str(exc)

        return evidence

    async def analyze_incident(self, investigation_request: InvestigationRequest) -> InvestigationResult:
        detection = investigation_request.detection_result
        try:
            evidence = await self.gather_evidence(detection)
            safe_incident_data = build_protected_evidence_bundle("incident_data", evidence, source="event")
            safe_threat_intel = build_protected_evidence_bundle(
                "threat_intel",
                evidence.get("threat_intelligence", {}),
                source="mcp",
            )
            safe_network_data = build_protected_evidence_bundle(
                "network_data",
                evidence.get("network_analysis", {}),
                source="mcp",
            )
            prompt = (
                investigator_analyze_incident_template
                .replace("{incident_data}", json.dumps(safe_incident_data, indent=2))
                .replace("{threat_intel}", json.dumps(safe_threat_intel, indent=2))
                .replace("{network_data}", json.dumps(safe_network_data, indent=2))
            )
            prompt = (
                "Return only valid json matching the investigation schema.\n\n"
                f"PROMPT INJECTION DEFENSE:\n{PROMPT_INJECTION_INSTRUCTIONS}\n\n"
                f"{prompt}\n\nINJECTION RISK REPORT:\n"
                f"{json.dumps(evidence.get('prompt_injection_risk', {}), indent=2)}"
            )

            if self.llm.available:
                system_prompt = (
                    f"{investigator_instructions}\n\n{PROMPT_INJECTION_INSTRUCTIONS}\n\n"
                    "Return only valid json as a single json object."
                )
                raw_result = await self.llm.complete_json(system_prompt, prompt)
                parsed = InvestigationEnvelope.model_validate(raw_result)
                return self._persist_investigation(
                    self._build_investigation_result(parsed.investigation, detection, evidence)
                )

            return self.create_fallback_investigation(detection, evidence)
        except Exception as exc:
            print(f"Error in incident analysis: {exc}")
            return self.create_fallback_investigation(detection)

    def _build_investigation_result(
        self,
        analysis: InvestigationAnalysisSchema,
        detection: DetectionResult,
        evidence: Optional[Dict] = None,
    ) -> InvestigationResult:
        investigation_details = analysis.investigation_details.model_dump(mode="json")
        if evidence and evidence.get("prompt_injection_risk"):
            investigation_details["prompt_injection_risk"] = evidence["prompt_injection_risk"]
        if evidence and evidence.get("review_gate"):
            investigation_details["review_gate"] = evidence["review_gate"]
        return InvestigationResult(
            event_id=detection.event_id,
            timestamp=datetime.now().isoformat(),
            investigator_name="LLM Investigator",
            analysis_summary=analysis.analysis_summary,
            threat_assessment=normalize_severity(analysis.threat_assessment, detection.severity),
            affected_assets=analysis.affected_assets or [
                value for value in [detection.target_ip, detection.source_ip] if value
            ],
            attack_vector=analysis.attack_vector,
            confidence_score=analysis.confidence_score,
            investigation_details=investigation_details,
        )

    def _persist_investigation(self, investigation: InvestigationResult) -> InvestigationResult:
        investigation.id = self.db.insert_investigation(investigation)
        return investigation

    def create_fallback_investigation(
        self,
        detection: DetectionResult,
        evidence: Optional[Dict] = None,
    ) -> InvestigationResult:
        investigation = InvestigationResult(
            event_id=detection.event_id,
            timestamp=datetime.now().isoformat(),
            investigator_name="Fallback Investigator",
            analysis_summary=(
                f"Automated investigation found likely {detection.event_type.replace('_', ' ')} "
                f"activity originating from {detection.source_ip} with {detection.evidence_count} "
                f"supporting event(s)."
            ),
            threat_assessment=normalize_severity(detection.severity, "medium"),
            affected_assets=[value for value in [detection.target_ip, detection.source_ip] if value],
            attack_vector=detection.event_type,
            confidence_score=detection.confidence,
            investigation_details={
                "detection_method": "signature_or_fallback",
                "fallback_analysis": True,
                "original_detection": detection.model_dump(mode="json"),
                "evidence": evidence or {},
                "review_gate": (evidence or {}).get("review_gate", {}),
            },
        )
        return self._persist_investigation(investigation)

    async def investigate_detection(self, detection: DetectionResult) -> InvestigationResult:
        print(f"Investigating {detection.event_type} incident from {detection.source_ip}")
        request = InvestigationRequest(detection_result=detection)
        investigation = await self.analyze_incident(request)
        print(f"Investigation completed: {investigation.analysis_summary}")
        return investigation

    async def investigate_batch(self, detections: List[DetectionResult]) -> List[InvestigationResult]:
        investigations = []
        for detection in detections:
            investigations.append(await self.investigate_detection(detection))
        return investigations

    def get_investigation_history(self, event_id: Optional[int] = None) -> List[InvestigationResult]:
        return self.db.get_investigations(event_id)


if __name__ == "__main__":
    investigator = InvestigatorAgent()
    print("Investigator agent initialized. Use investigate_detection() to analyze incidents.")
