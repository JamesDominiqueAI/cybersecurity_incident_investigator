from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional
import json

from pydantic import BaseModel, Field

from agent_schemas import DetectionEnvelope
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
from security_db import EventType, SecurityDatabase, SecurityEvent
from security_templates import detector_analyze_logs_template, detector_instructions


class DetectionResult(BaseModel):
    event_id: int
    timestamp: str
    source_ip: str
    target_ip: Optional[str]
    username: Optional[str]
    event_type: str
    severity: str
    description: str
    confidence: float
    pattern_matched: str
    raw_log: str
    related_event_ids: List[int] = Field(default_factory=list)
    evidence_count: int = 1


class DetectorAgent:
    def __init__(
        self,
        model_name: str = "gpt-4o-mini",
        db: Optional[SecurityDatabase] = None,
        mcp_client: Optional[MCPClient] = None,
    ):
        self.model_name = model_name
        self.db = db or SecurityDatabase()
        self.detected_incidents: List[DetectionResult] = []
        self.llm = JSONLLMClient(model_name)
        self.retriever = SecurityRAGRetriever(self.db)
        self.mcp_client = mcp_client or MCPClient()

    async def _gather_mcp_detection_context(self, logs: List[Dict]) -> Dict:
        if not logs:
            return {"recent_events": [], "source_ip_events": [], "event_type_events": [], "threat_intelligence": {}, "errors": []}

        seed = logs[0]
        context = {
            "recent_events": [],
            "source_ip_events": [],
            "event_type_events": [],
            "threat_intelligence": {},
            "errors": [],
        }

        async def capture(name: str, coro):
            try:
                context[name] = await coro
            except MCPClientError as exc:
                context["errors"].append(str(exc))
            except Exception as exc:
                context["errors"].append(f"{name} failed: {exc}")

        await capture("recent_events", self.mcp_client.get_recent_security_events(hours=24))
        if seed.get("source_ip"):
            await capture("source_ip_events", self.mcp_client.get_security_events_by_ip(seed["source_ip"]))
            await capture("threat_intelligence", self.mcp_client.get_network_threat_intelligence(seed["source_ip"]))
        if seed.get("event_type"):
            await capture("event_type_events", self.mcp_client.get_security_events_by_type(seed["event_type"]))
        return context

    async def analyze_logs_for_anomalies(self, logs: List[Dict]) -> List[DetectionResult]:
        try:
            if not logs or not self.llm.available:
                return []

            sanitized_logs = build_protected_evidence_bundle("security_logs", logs, source="log")
            injection_report = assess_prompt_injection_risk(logs, path="security_logs")
            prompt = detector_analyze_logs_template.format(
                logs=json.dumps(sanitized_logs, indent=2),
                current_time=datetime.now().isoformat(),
            )
            historical_context = self.retriever.build_detection_context(
                logs[0].get("source_ip", ""),
                logs[0].get("target_ip"),
                logs[0].get("event_type", ""),
                [int(item.get("id") or 0) for item in logs if item.get("id")],
            )
            mcp_context = await self._gather_mcp_detection_context(logs)
            prompt = (
                f"{prompt}\n\nPROMPT INJECTION DEFENSE:\n"
                f"{PROMPT_INJECTION_INSTRUCTIONS}\n\nINJECTION RISK REPORT:\n"
                f"{json.dumps(injection_report, indent=2)}\n\nRETRIEVED HISTORICAL CONTEXT:\n"
                f"{json.dumps(build_protected_evidence_bundle('historical_context', historical_context, source='rag'), indent=2)}"
                f"\n\nMCP DETECTION CONTEXT:\n"
                f"{json.dumps(build_protected_evidence_bundle('mcp_detection_context', mcp_context, source='mcp'), indent=2)}"
            )
            system_prompt = f"{detector_instructions}\n\n{PROMPT_INJECTION_INSTRUCTIONS}"
            raw_result = await self.llm.complete_json(system_prompt, prompt)
            payload = DetectionEnvelope.model_validate(raw_result)

            detections: List[DetectionResult] = []
            for item in payload.detections:
                matching_events = [
                    event for event in logs
                    if event.get("source_ip") == item.source_ip
                    and (
                        not item.target_ip
                        or event.get("target_ip") == item.target_ip
                    )
                ]
                seed = matching_events[0] if matching_events else logs[0]
                detections.append(
                    DetectionResult(
                        event_id=int(seed.get("id") or 0),
                        timestamp=seed.get("timestamp", datetime.now().isoformat()),
                        source_ip=item.source_ip,
                        target_ip=item.target_ip,
                        username=item.username,
                        event_type=item.event_type,
                        severity=item.severity,
                        description=clamp_text(item.description, 280),
                        confidence=item.confidence,
                        pattern_matched=item.pattern_matched,
                        raw_log=clamp_text(seed.get("raw_log", "Derived from LLM analysis"), 280),
                        related_event_ids=[
                            int(event.get("id") or 0) for event in matching_events if event.get("id")
                        ],
                        evidence_count=max(1, len(matching_events)),
                    )
                )
            return detections
        except Exception as exc:
            print(f"Error in log analysis: {exc}")
            return []

    def detect_brute_force_attempts(self, events: List[SecurityEvent]) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        grouped: Dict[tuple[str, str, str], List[SecurityEvent]] = defaultdict(list)

        for event in events:
            if event.event_type == EventType.FAILED_LOGIN:
                key = (
                    event.source_ip,
                    event.target_ip or "unknown",
                    event.username or "unknown",
                )
                grouped[key].append(event)

        for group in grouped.values():
            if len(group) < 5:
                continue

            timestamps = [datetime.fromisoformat(event.timestamp) for event in group]
            time_span = max(timestamps) - min(timestamps)
            if time_span.total_seconds() > 3600:
                continue

            detections.append(
                DetectionResult(
                    event_id=group[0].id or 0,
                    timestamp=datetime.now().isoformat(),
                    source_ip=group[0].source_ip,
                    target_ip=group[0].target_ip,
                    username=group[0].username,
                    event_type="brute_force",
                    severity="high",
                    description=(
                        f"Brute force attack detected: {len(group)} failed login attempts "
                        f"from {group[0].source_ip} against {group[0].username or 'unknown user'}"
                    ),
                    confidence=min(0.99, 0.6 + (len(group) * 0.04)),
                    pattern_matched="multiple_failed_logins",
                    raw_log=f"Brute force pattern across {len(group)} events in {time_span.total_seconds() / 60:.1f} minutes",
                    related_event_ids=[event.id for event in group if event.id],
                    evidence_count=len(group),
                )
            )
        return detections

    def detect_privilege_escalation(self, events: List[SecurityEvent]) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        for event in events:
            if event.event_type == EventType.UNAUTHORIZED_ACCESS:
                detections.append(
                    DetectionResult(
                        event_id=event.id or 0,
                        timestamp=event.timestamp,
                        source_ip=event.source_ip,
                        target_ip=event.target_ip,
                        username=event.username,
                        event_type="privilege_escalation",
                        severity="high" if event.severity.value != "critical" else "critical",
                        description=clamp_text(event.description, 280),
                        confidence=0.82 if event.severity.value != "critical" else 0.92,
                        pattern_matched="unauthorized_access",
                        raw_log=event.raw_log,
                        related_event_ids=[event.id] if event.id else [],
                        evidence_count=1,
                    )
                )
        return detections

    def detect_data_exfiltration(self, events: List[SecurityEvent]) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        for event in events:
            has_transfer_indicator = (
                event.event_type == EventType.DATA_EXFILTRATION
                or "data_transfer" in event.metadata
                or "large_file" in event.metadata
                or "file_size" in event.metadata
                or event.metadata.get("destination")
            )
            if has_transfer_indicator:
                detections.append(
                    DetectionResult(
                        event_id=event.id or 0,
                        timestamp=event.timestamp,
                        source_ip=event.source_ip,
                        target_ip=event.target_ip,
                        username=event.username,
                        event_type="data_exfiltration",
                        severity="critical",
                        description=clamp_text(event.description, 280),
                        confidence=0.9,
                        pattern_matched="large_data_transfer",
                        raw_log=event.raw_log,
                        related_event_ids=[event.id] if event.id else [],
                        evidence_count=1,
                    )
                )
        return detections

    def detect_malware_activity(self, events: List[SecurityEvent]) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        for event in events:
            if event.event_type == EventType.MALWARE_DETECTION:
                detections.append(
                    DetectionResult(
                        event_id=event.id or 0,
                        timestamp=event.timestamp,
                        source_ip=event.source_ip,
                        target_ip=event.target_ip,
                        username=event.username,
                        event_type="malware_detection",
                        severity="high",
                        description=clamp_text(event.description, 280),
                        confidence=0.95,
                        pattern_matched="malware_signature",
                        raw_log=event.raw_log,
                        related_event_ids=[event.id] if event.id else [],
                        evidence_count=1,
                    )
                )
        return detections

    def detect_suspicious_network_activity(self, events: List[SecurityEvent]) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        grouped: Dict[str, List[SecurityEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == EventType.SUSPICIOUS_NETWORK:
                grouped[event.source_ip].append(event)

        for ip, group in grouped.items():
            targets = {event.target_ip for event in group if event.target_ip}
            unique_behaviors = {event.description for event in group}
            if len(targets) >= 2 or len(unique_behaviors) >= 2:
                detections.append(
                    DetectionResult(
                        event_id=group[0].id or 0,
                        timestamp=datetime.now().isoformat(),
                        source_ip=ip,
                        target_ip=None,
                        username=None,
                        event_type="suspicious_network",
                        severity="medium",
                        description=(
                            f"Suspicious network reconnaissance detected from {ip} "
                            f"across {len(group)} related events"
                        ),
                        confidence=min(0.9, 0.55 + (0.08 * len(group))),
                        pattern_matched="network_reconnaissance",
                        raw_log=group[0].raw_log,
                        related_event_ids=[event.id for event in group if event.id],
                        evidence_count=len(group),
                    )
                )
        return detections

    def correlate_detections(self, detections: List[DetectionResult]) -> List[DetectionResult]:
        grouped: Dict[tuple[str, str, str], List[DetectionResult]] = defaultdict(list)
        for detection in detections:
            key = (
                detection.source_ip,
                detection.target_ip or "unknown",
                detection.event_type,
            )
            grouped[key].append(detection)

        correlated: List[DetectionResult] = []
        for group in grouped.values():
            primary = max(group, key=lambda item: (item.confidence, item.evidence_count))
            related_ids = sorted({
                item_id
                for detection in group
                for item_id in ([detection.event_id] + detection.related_event_ids)
                if item_id
            })
            primary.related_event_ids = related_ids
            primary.evidence_count = max(primary.evidence_count, len(related_ids), len(group))
            primary.confidence = min(0.99, max(d.confidence for d in group) + (0.02 * (len(group) - 1)))
            primary.severity = normalize_severity(primary.severity, "medium")
            correlated.append(primary)

        return sorted(correlated, key=lambda item: (item.severity, item.confidence), reverse=True)

    async def run_detection_pipeline(self, hours_back: int = 1) -> List[DetectionResult]:
        print(f"Running detection pipeline for last {hours_back} hours...")
        recent_events = self.db.get_recent_events(hours=hours_back)
        if not recent_events:
            print("No recent events found")
            return []

        print(f"Analyzing {len(recent_events)} recent events...")
        all_detections: List[DetectionResult] = []
        all_detections.extend(self.detect_brute_force_attempts(recent_events))
        all_detections.extend(self.detect_privilege_escalation(recent_events))
        all_detections.extend(self.detect_data_exfiltration(recent_events))
        all_detections.extend(self.detect_malware_activity(recent_events))
        all_detections.extend(self.detect_suspicious_network_activity(recent_events))
        all_detections.extend(
            await self.analyze_logs_for_anomalies(
                [event.model_dump(mode="json") for event in recent_events]
            )
        )

        correlated = self.correlate_detections(all_detections)
        self.detected_incidents.extend(correlated)
        for detection in correlated:
            print(f"DETECTION: {detection.event_type} - {detection.description}")
        return correlated

    def get_detected_incidents(self) -> List[DetectionResult]:
        return self.detected_incidents

    def clear_incidents(self):
        self.detected_incidents = []


if __name__ == "__main__":
    detector = DetectorAgent()
    print("Detector agent initialized. Run detection_pipeline() to start analysis.")
