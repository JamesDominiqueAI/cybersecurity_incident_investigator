import asyncio
import os
from typing import Dict, List, Optional, Tuple

import gradio as gr
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from detector import DetectorAgent
from guardrails import assess_prompt_injection_risk, clamp_text
from investigator import InvestigationResult, InvestigatorAgent
from responder import ResponseAction, ResponderAgent
from security_db import SecurityDatabase, SecurityEvent
from security_templates import css, js


def has_configured_openai_key() -> bool:
    value = os.getenv("OPENAI_API_KEY", "").strip()
    return bool(value and value != "your_openai_api_key_here")


class CybersecurityIncidentInvestigator:
    """Main orchestrator for the autonomous cybersecurity incident investigation system."""

    def __init__(self, model_name: str = "gpt-4o-mini", db: Optional[SecurityDatabase] = None):
        self.model_name = model_name
        self.db = db or SecurityDatabase()
        self.detector = DetectorAgent(model_name, db=self.db)
        self.investigator = InvestigatorAgent(model_name, db=self.db)
        self.responder = ResponderAgent(model_name, db=self.db)
        self.current_investigations: List[InvestigationResult] = []
        self.current_responses: Dict[int, List[ResponseAction]] = {}

    async def run_full_investigation_pipeline(self, hours_back: int = 1) -> Dict:
        hours_back = max(1, min(hours_back, 168))
        detections = await self.detector.run_detection_pipeline(hours_back)
        if not detections:
            return {
                "status": "no_incidents",
                "message": "No security incidents detected in the selected window.",
                "detections": [],
                "investigations": [],
                "responses": {},
                "summary": self._build_summary([], [], {}),
            }

        investigations = await self.investigator.investigate_batch(detections)
        self.current_investigations = investigations
        responses = await self.responder.respond_to_batch(investigations)
        self.current_responses = responses
        prioritized_investigations = self.responder.prioritize_responses(investigations)
        return {
            "status": "incidents_found",
            "message": "Incidents found and processed successfully.",
            "detections": detections,
            "investigations": prioritized_investigations,
            "responses": responses,
            "summary": self._build_summary(detections, investigations, responses),
        }

    def _build_summary(self, detections, investigations, responses) -> Dict:
        return {
            "total_detections": len(detections),
            "total_investigations": len(investigations),
            "total_responses": sum(len(actions) for actions in responses.values()) if responses else 0,
            "high_priority_incidents": len(
                [item for item in investigations if item.threat_assessment in ["critical", "high"]]
            ),
        }

    def get_dashboard_data(self) -> Dict:
        recent_events = self.db.get_recent_events(hours=24)
        investigations = self.db.get_investigations()
        response_actions = self.db.get_response_actions()
        stats = {
            "total_events_24h": len(recent_events),
            "total_investigations": len(investigations),
            "total_responses": len(response_actions),
            "active_incidents": len(
                [item for item in investigations if item.threat_assessment in ["critical", "high"]]
            ),
            "events_by_type": self._count_events_by_type(recent_events),
            "investigations_by_severity": self._count_investigations_by_severity(investigations),
        }
        return {
            "stats": stats,
            "recent_events": recent_events,
            "investigations": investigations,
            "response_actions": response_actions,
        }

    def _count_events_by_type(self, events: List[SecurityEvent]) -> Dict:
        counts = {}
        for event in events:
            event_type = event.event_type.value
            counts[event_type] = counts.get(event_type, 0) + 1
        return counts

    def _count_investigations_by_severity(self, investigations: List[InvestigationResult]) -> Dict:
        counts = {}
        for investigation in investigations:
            severity = investigation.threat_assessment
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def get_action_choices(self) -> List[Tuple[str, str]]:
        actions = self.db.get_response_actions()
        return [
            (
                f"Action {action.id} | {action.action_type} | {action.priority} | {action.status}",
                str(action.id),
            )
            for action in actions
            if action.id is not None and action.status in {"pending", "in_progress"}
        ]

    def _normalize_action_id(self, action_id: str) -> Optional[int]:
        text = str(action_id or "").strip()
        if not text:
            return None
        if text.isdigit():
            return int(text)
        if text.lower().startswith("action "):
            head = text.split("|", 1)[0].strip()
            candidate = head.replace("Action", "", 1).strip()
            if candidate.isdigit():
                return int(candidate)
        return None

    def approve_action(self, action_id: str, analyst: str) -> str:
        normalized_action_id = self._normalize_action_id(action_id)
        if normalized_action_id is None:
            return "Select an action to approve."
        note = f"Approved by {analyst or 'Analyst'} for automated playbook execution."
        self.responder.update_action_status(normalized_action_id, "in_progress", note)
        return f"Approved action {normalized_action_id}."

    def execute_action(self, action_id: str, analyst: str) -> str:
        normalized_action_id = self._normalize_action_id(action_id)
        if normalized_action_id is None:
            return "Select an action to execute."
        action = next((item for item in self.db.get_response_actions() if item.id == normalized_action_id), None)
        if action is None:
            return f"Action {normalized_action_id} not found."
        self.responder.automate_action(action, approved_by=analyst)
        refreshed = next((item for item in self.db.get_response_actions() if item.id == normalized_action_id), None)
        final_status = refreshed.status if refreshed else action.status
        return f"Executed action {normalized_action_id}. Final status: {final_status}."

    def auto_execute_high_priority(self, analyst: str) -> str:
        gated_ids = {
            item.id
            for item in self.db.get_investigations()
            if isinstance(item.investigation_details, dict)
            and isinstance(item.investigation_details.get("review_gate"), dict)
            and item.investigation_details.get("review_gate", {}).get("required")
        }
        actions = [
            item
            for item in self.db.get_response_actions()
            if item.priority == "high"
            and item.status != "completed"
            and item.investigation_id not in gated_ids
        ]
        if not actions:
            return "No high-priority actions available for automation. Review-gated incidents require analyst handling."
        for action in actions:
            self.responder.automate_action(action, approved_by=analyst)
        return f"Executed {len(actions)} high-priority actions for {analyst or 'Analyst'}."


class IncidentDashboard:
    def __init__(self, investigator: CybersecurityIncidentInvestigator):
        self.investigator = investigator
        self.ui = None

    def create_ui(self):
        with gr.Blocks(css=css, js=js, theme=gr.themes.Soft()) as ui:
            gr.HTML(self._hero_html())
            with gr.Tabs():
                with gr.Tab("Operations"):
                    with gr.Row():
                        stats_box = gr.HTML(self._get_stats_html(), elem_classes="glass-card")
                    ops_status = gr.Markdown(self._render_ops_status("Idle. Ready to run the pipeline.", "ready"))
                    with gr.Row():
                        incidents_table = gr.Dataframe(
                            headers=["ID", "Type", "Severity", "Source", "Description", "Confidence"],
                            row_count=10,
                            elem_classes="glass-card",
                        )
                    with gr.Row():
                        timeline_chart = gr.Plot(elem_classes="glass-card")
                    with gr.Row():
                        responses_table = gr.Dataframe(
                            headers=["Investigation ID", "Action Type", "Priority", "Status", "Assigned To", "Notes"],
                            row_count=10,
                            elem_classes="glass-card",
                        )
                    with gr.Row():
                        run_button = gr.Button("Run Investigation Pipeline", variant="primary")
                        refresh_button = gr.Button("Refresh Dashboard")
                with gr.Tab("Analyst Workflow"):
                    gr.HTML(self._workflow_intro())
                    injection_panel = gr.HTML(self._format_prompt_injection_panel(), elem_classes="glass-card")
                    analyst_name = gr.Textbox(label="Analyst", value="SOC Analyst")
                    action_selector = gr.Dropdown(label="Pending / In-Progress Actions", choices=self.investigator.get_action_choices())
                    workflow_status = gr.Markdown("Select an action and approve it before execution.")
                    with gr.Row():
                        approve_button = gr.Button("Approve Selected Action")
                        execute_button = gr.Button("Execute Selected Action", variant="primary")
                        auto_button = gr.Button("Auto-Execute All High Priority")
                    analyst_queue = gr.Dataframe(
                        headers=["Action ID", "Type", "Priority", "Status", "Assigned To", "Notes"],
                        row_count=10,
                        value=self._format_analyst_queue(),
                        elem_classes="glass-card",
                    )

            run_button.click(
                fn=self.run_pipeline_stream,
                inputs=[],
                outputs=[ops_status, stats_box, incidents_table, timeline_chart, responses_table, analyst_queue, action_selector, injection_panel],
            )
            refresh_button.click(
                fn=self.refresh_dashboard_ui,
                inputs=[],
                outputs=[ops_status, stats_box, incidents_table, timeline_chart, responses_table, analyst_queue, action_selector, injection_panel],
            )
            approve_button.click(
                fn=self.approve_selected_action,
                inputs=[action_selector, analyst_name],
                outputs=[workflow_status, analyst_queue, action_selector, injection_panel],
            )
            execute_button.click(
                fn=self.execute_selected_action,
                inputs=[action_selector, analyst_name],
                outputs=[workflow_status, analyst_queue, action_selector, injection_panel],
            )
            auto_button.click(
                fn=self.auto_execute_high_priority,
                inputs=[analyst_name],
                outputs=[workflow_status, analyst_queue, action_selector, injection_panel],
            )

        self.ui = ui
        return ui.queue()

    def _hero_html(self) -> str:
        mode = "LLM + Embedding RAG enabled" if has_configured_openai_key() else "Fallback LLM mode with local embedding RAG"
        return (
            "<div class='hero-shell'>"
            "<div class='hero-badge'>Cybersecurity Incident Investigator</div>"
            "<h1 class='hero-title'>Agentic Incident Analysis Workbench</h1>"
            "<p class='hero-subtitle'>Detector, investigator, responder, Chroma-ready RAG, MCP enrichment, and analyst-controlled automation.</p>"
            f"<div class='hero-mode'>{mode}</div>"
            "</div>"
        )

    def _workflow_intro(self) -> str:
        return (
            "<div class='workflow-note'>"
            "<strong>Analyst workflow</strong><br/>"
            "Approve actions before they enter the simulated automation runner. Execution remains defensive and local to this prototype."
            "<br/><span class='workflow-subnote'>The prompt-injection panel below highlights suspicious instruction-like content caught during analysis.</span>"
            "</div>"
        )

    def _get_stats_html(self) -> str:
        stats = self.investigator.get_dashboard_data()["stats"]
        return f"""
        <div class='stats-grid'>
            <div class='stat-card'>
                <div class='stat-value'>{stats['total_events_24h']}</div>
                <div class='stat-label'>Events (24h)</div>
            </div>
            <div class='stat-card'>
                <div class='stat-value'>{stats['total_investigations']}</div>
                <div class='stat-label'>Investigations</div>
            </div>
            <div class='stat-card'>
                <div class='stat-value'>{stats['total_responses']}</div>
                <div class='stat-label'>Response Actions</div>
            </div>
            <div class='stat-card stat-alert'>
                <div class='stat-value'>{stats['active_incidents']}</div>
                <div class='stat-label'>Active Incidents</div>
            </div>
        </div>
        """

    def _render_ops_status(self, message: str, state: str = "info") -> str:
        tone = {
            "ready": "status-ready",
            "running": "status-running",
            "success": "status-success",
            "warning": "status-warning",
            "error": "status-error",
        }.get(state, "status-ready")
        return f"<div class='ops-status {tone}'>{clamp_text(message, 240)}</div>"

    def _format_analyst_queue(self):
        return [
            [
                action.id or 0,
                action.action_type,
                action.priority,
                action.status,
                action.assigned_to,
                clamp_text(action.execution_result or "", 120),
            ]
            for action in self.investigator.db.get_response_actions()
        ]

    def _extract_prompt_injection_risk(self, investigation: InvestigationResult) -> Dict:
        details = investigation.investigation_details or {}
        if not isinstance(details, dict):
            return {}
        direct = details.get("prompt_injection_risk")
        if isinstance(direct, dict):
            return direct
        evidence = details.get("evidence")
        if isinstance(evidence, dict):
            nested = evidence.get("prompt_injection_risk")
            if isinstance(nested, dict):
                return nested
        return {}

    def _format_prompt_injection_panel(self) -> str:
        investigations = self.investigator.db.get_investigations()
        investigation_findings = []
        for investigation in investigations:
            risk = self._extract_prompt_injection_risk(investigation)
            if not risk or not risk.get("finding_count"):
                continue
            investigation_findings.append((investigation, risk))

        event_findings = []
        for event in self.investigator.db.get_recent_events(hours=24):
            risk = assess_prompt_injection_risk(
                {
                    "raw_log": event.raw_log,
                    "metadata": event.metadata,
                    "description": event.description,
                },
                path=f"event:{event.id or 0}",
            )
            if not risk.get("finding_count"):
                continue
            event_findings.append((event, risk))

        if not investigation_findings and not event_findings:
            return (
                "<div class='prompt-panel'>"
                "<div class='prompt-panel-header'>Prompt-Injection Findings</div>"
                "<div class='prompt-panel-empty'>No prompt-injection attempts have been caught in recent investigations or events yet.</div>"
                "</div>"
            )

        finding_rows = []
        total_findings = (
            sum(int(risk.get("finding_count", 0)) for _, risk in investigation_findings)
            + sum(int(risk.get("finding_count", 0)) for _, risk in event_findings)
        )
        blocked_count = (
            sum(1 for _, risk in investigation_findings if risk.get("blocked"))
            + sum(1 for _, risk in event_findings if risk.get("blocked"))
        )
        for investigation, risk in investigation_findings[:6]:
            top_paths = ", ".join(
                clamp_text(item.get("path", "unknown"), 46)
                for item in risk.get("findings", [])[:2]
            ) or "n/a"
            top_signals = ", ".join(
                clamp_text(signal.get("signal", "unknown"), 22)
                for item in risk.get("findings", [])[:2]
                for signal in item.get("signals", [])[:2]
            ) or "n/a"
            finding_rows.append(
                "<tr>"
                f"<td>{investigation.id or 0}</td>"
                "<td>investigation</td>"
                f"<td>{clamp_text(investigation.attack_vector, 28)}</td>"
                f"<td>{risk.get('highest_risk', 0.0):.2f}</td>"
                f"<td>{'blocked' if risk.get('blocked') else 'observed'}</td>"
                f"<td>{top_paths}</td>"
                f"<td>{top_signals}</td>"
                "</tr>"
            )
        for event, risk in event_findings[:6]:
            top_paths = ", ".join(
                clamp_text(item.get("path", "unknown"), 46)
                for item in risk.get("findings", [])[:2]
            ) or "n/a"
            top_signals = ", ".join(
                clamp_text(signal.get("signal", "unknown"), 22)
                for item in risk.get("findings", [])[:2]
                for signal in item.get("signals", [])[:2]
            ) or "n/a"
            finding_rows.append(
                "<tr>"
                f"<td>{event.id or 0}</td>"
                "<td>event</td>"
                f"<td>{clamp_text(event.event_type.value, 28)}</td>"
                f"<td>{risk.get('highest_risk', 0.0):.2f}</td>"
                f"<td>{'blocked' if risk.get('blocked') else 'observed'}</td>"
                f"<td>{top_paths}</td>"
                f"<td>{top_signals}</td>"
                "</tr>"
            )

        return (
            "<div class='prompt-panel'>"
            "<div class='prompt-panel-header-row'>"
            "<div>"
            "<div class='prompt-panel-header'>Prompt-Injection Findings</div>"
            "<div class='prompt-panel-subtitle'>Captured from stored investigations and recent event evidence, then sanitized before LLM analysis.</div>"
            "</div>"
            f"<div class='prompt-panel-metrics'><span>{len(investigation_findings)} investigations</span><span>{len(event_findings)} events</span><span>{total_findings} findings</span><span>{blocked_count} blocked</span></div>"
            "</div>"
            "<table class='prompt-panel-table'>"
            "<thead><tr><th>Record</th><th>Source</th><th>Vector</th><th>Risk</th><th>Status</th><th>Paths</th><th>Signals</th></tr></thead>"
            f"<tbody>{''.join(finding_rows)}</tbody>"
            "</table>"
            "</div>"
        )

    def run_pipeline(self):
        try:
            result = asyncio.run(self.investigator.run_full_investigation_pipeline(hours_back=1))
            return self._format_dashboard_outputs(result)
        except Exception as exc:
            return self._error_dashboard_outputs(f"Pipeline failed: {exc}")

    def refresh_dashboard(self):
        try:
            data = self.investigator.get_dashboard_data()
            return self._format_dashboard_outputs_from_data(data)
        except Exception as exc:
            return self._error_dashboard_outputs(f"Refresh failed: {exc}")

    def run_pipeline_ui(self):
        stats_html, incidents, chart, responses = self.run_pipeline()
        return (
            self._render_ops_status("Pipeline completed.", "success"),
            stats_html,
            incidents,
            chart,
            responses,
            self._format_analyst_queue(),
            gr.update(choices=self.investigator.get_action_choices(), value=None),
            self._format_prompt_injection_panel(),
        )

    def run_pipeline_stream(self):
        yield (
            self._render_ops_status("Detection phase started. Gathering recent events and building the first incident view.", "running"),
            self._get_stats_html(),
            [],
            self._loading_chart("Detection in progress..."),
            [],
            self._format_analyst_queue(),
            gr.update(choices=self.investigator.get_action_choices()),
            self._format_prompt_injection_panel(),
        )

        try:
            detections = asyncio.run(self.investigator.detector.run_detection_pipeline(hours_back=1))
            detection_chart = self._create_timeline_chart(detections)
            detection_rows = self._format_detection_rows(detections)
            yield (
                self._render_ops_status(
                    f"Detection complete. Found {len(detections)} potential incidents. Starting investigation.",
                    "running",
                ),
                self._get_stats_html(),
                detection_rows,
                detection_chart,
                [],
                self._format_analyst_queue(),
                gr.update(choices=self.investigator.get_action_choices(), value=None),
                self._format_prompt_injection_panel(),
            )

            if not detections:
                yield (
                    self._render_ops_status("No incidents detected in the selected window.", "warning"),
                    self._get_stats_html(),
                    [],
                    detection_chart,
                    [],
                    self._format_analyst_queue(),
                    gr.update(choices=self.investigator.get_action_choices(), value=None),
                    self._format_prompt_injection_panel(),
                )
                return

            investigations = asyncio.run(self.investigator.investigator.investigate_batch(detections))
            self.investigator.current_investigations = investigations
            prioritized = self.investigator.responder.prioritize_responses(investigations)
            yield (
                self._render_ops_status(
                    f"Investigation complete. Analyzed {len(investigations)} incidents. Building response plans.",
                    "running",
                ),
                self._get_stats_html(),
                self._format_investigation_rows(prioritized),
                detection_chart,
                [],
                self._format_analyst_queue(),
                gr.update(choices=self.investigator.get_action_choices(), value=None),
                self._format_prompt_injection_panel(),
            )

            responses = asyncio.run(self.investigator.responder.respond_to_batch(investigations))
            self.investigator.current_responses = responses
            result = {
                "status": "incidents_found",
                "detections": detections,
                "investigations": prioritized,
                "responses": responses,
            }
            stats_html, incidents, chart, responses_data = self._format_dashboard_outputs(result)
            yield (
                self._render_ops_status(
                    f"Pipeline complete. {len(detections)} detections, {len(investigations)} investigations, and {sum(len(items) for items in responses.values())} response actions ready.",
                    "success",
                ),
                stats_html,
                incidents,
                chart,
                responses_data,
                self._format_analyst_queue(),
                gr.update(choices=self.investigator.get_action_choices(), value=None),
                self._format_prompt_injection_panel(),
            )
        except Exception as exc:
            stats_html, incidents, chart, responses = self._error_dashboard_outputs(f"Pipeline failed: {exc}")
            yield (
                self._render_ops_status(f"Pipeline failed: {exc}", "error"),
                stats_html,
                incidents,
                chart,
                responses,
                self._format_analyst_queue(),
                gr.update(choices=self.investigator.get_action_choices(), value=None),
                self._format_prompt_injection_panel(),
            )

    def refresh_dashboard_ui(self):
        stats_html, incidents, chart, responses = self.refresh_dashboard()
        return (
            self._render_ops_status("Dashboard refreshed.", "ready"),
            stats_html,
            incidents,
            chart,
            responses,
            self._format_analyst_queue(),
            gr.update(choices=self.investigator.get_action_choices(), value=None),
            self._format_prompt_injection_panel(),
        )

    def approve_selected_action(self, action_id: str, analyst: str):
        message = self.investigator.approve_action(action_id, analyst)
        return (
            message,
            self._format_analyst_queue(),
            gr.update(choices=self.investigator.get_action_choices(), value=None),
            self._format_prompt_injection_panel(),
        )

    def execute_selected_action(self, action_id: str, analyst: str):
        message = self.investigator.execute_action(action_id, analyst)
        return (
            message,
            self._format_analyst_queue(),
            gr.update(choices=self.investigator.get_action_choices(), value=None),
            self._format_prompt_injection_panel(),
        )

    def auto_execute_high_priority(self, analyst: str):
        message = self.investigator.auto_execute_high_priority(analyst)
        return (
            message,
            self._format_analyst_queue(),
            gr.update(choices=self.investigator.get_action_choices(), value=None),
            self._format_prompt_injection_panel(),
        )

    def _error_dashboard_outputs(self, message: str):
        empty_chart = px.line(title=clamp_text(message, 120))
        return self._get_stats_html(), [], empty_chart, []

    def _loading_chart(self, title: str):
        fig = px.line(title=clamp_text(title, 120))
        fig.update_layout(height=320, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
        return fig

    def _format_detection_rows(self, detections):
        return [
            [
                detection.event_id or 0,
                detection.event_type,
                detection.severity,
                ", ".join([value for value in [detection.target_ip, detection.source_ip] if value][:2]) or "Unknown",
                clamp_text(detection.description, 100),
                f"{detection.confidence:.2f}",
            ]
            for detection in detections
        ]

    def _format_investigation_rows(self, investigations):
        return [
            [
                investigation.id or 0,
                investigation.attack_vector,
                investigation.threat_assessment,
                ", ".join(investigation.affected_assets[:2]) or "Unknown",
                clamp_text(investigation.analysis_summary, 100),
                f"{investigation.confidence_score:.2f}",
            ]
            for investigation in investigations
        ]

    def _format_dashboard_outputs(self, result: Dict):
        incidents_data = [
            [
                investigation.id or 0,
                investigation.attack_vector,
                investigation.threat_assessment,
                ", ".join(investigation.affected_assets[:2]) or "Unknown",
                clamp_text(investigation.analysis_summary, 100),
                f"{investigation.confidence_score:.2f}",
            ]
            for investigation in result.get("investigations", [])
        ]
        responses_data = []
        for inv_id, actions in result.get("responses", {}).items():
            for action in actions:
                responses_data.append([
                    inv_id,
                    action.action_type,
                    action.priority,
                    action.status,
                    action.assigned_to,
                    clamp_text(action.execution_result or "", 80),
                ])
        timeline_fig = self._create_timeline_chart(result.get("detections", []))
        return self._get_stats_html(), incidents_data, timeline_fig, responses_data

    def _format_dashboard_outputs_from_data(self, data: Dict):
        incidents_data = [
            [
                investigation.id or 0,
                investigation.attack_vector,
                investigation.threat_assessment,
                ", ".join(investigation.affected_assets[:2]) or "Unknown",
                clamp_text(investigation.analysis_summary, 100),
                f"{investigation.confidence_score:.2f}",
            ]
            for investigation in data["investigations"]
        ]
        responses_data = [
            [
                action.investigation_id,
                action.action_type,
                action.priority,
                action.status,
                action.assigned_to,
                clamp_text(action.execution_result or "", 80),
            ]
            for action in data["response_actions"]
        ]
        return self._get_stats_html(), incidents_data, self._create_timeline_chart(data["recent_events"]), responses_data

    def _create_timeline_chart(self, events):
        if not events:
            return px.line(title="No Events to Display")
        df_data = []
        for event in events:
            if hasattr(event, "event_type") and hasattr(event.event_type, "value"):
                event_type = event.event_type.value
                severity = event.severity.value if hasattr(event, "severity") else "unknown"
            else:
                event_type = getattr(event, "event_type", "unknown")
                severity = getattr(event, "severity", "unknown")
            df_data.append({"timestamp": event.timestamp, "event_type": event_type, "severity": severity})
        df = pd.DataFrame(df_data)
        if df.empty:
            return px.line(title="No Events to Display")
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.dropna(subset=["timestamp"]).sort_values("timestamp")
        if df.empty:
            return px.line(title="No Valid Timeline Data")
        df["severity"] = df["severity"].fillna("unknown").astype(str).str.lower()
        df["event_type"] = df["event_type"].fillna("unknown").astype(str)
        category_order = [
            event_type
            for event_type in ["brute_force", "privilege_escalation", "data_exfiltration", "malware_detection", "suspicious_network"]
            if event_type in set(df["event_type"])
        ]
        if not category_order:
            category_order = sorted(df["event_type"].unique().tolist())
        severity_colors = {"critical": "#ef4444", "high": "#f97316", "medium": "#facc15", "low": "#22c55e", "unknown": "#60a5fa"}
        if len(df) > 30:
            bucket = "5min" if len(df) <= 120 else "15min"
            aggregated = (
                df.assign(time_bucket=df["timestamp"].dt.floor(bucket))
                .groupby(["time_bucket", "event_type", "severity"], as_index=False)
                .size()
                .rename(columns={"size": "count"})
            )
            aggregated["bubble_size"] = aggregated["count"].clip(upper=8) * 8 + 8
            aggregated["severity_rank"] = aggregated["severity"].map(
                {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
            )
            aggregated = aggregated.sort_values(["time_bucket", "severity_rank"])
            fig = go.Figure()
            for severity in ["critical", "high", "medium", "low", "unknown"]:
                subset = aggregated[aggregated["severity"] == severity]
                if subset.empty:
                    continue
                fig.add_trace(
                    go.Scatter(
                        x=subset["time_bucket"],
                        y=subset["event_type"],
                        mode="markers",
                        name=severity.title(),
                        marker={
                            "size": subset["bubble_size"],
                            "color": severity_colors[severity],
                            "line": {"width": 1.2, "color": "#081120"},
                            "opacity": 0.92,
                        },
                        customdata=subset[["count"]],
                        hovertemplate=(
                            "<b>%{y}</b><br>"
                            "Window: %{x}<br>"
                            "Events: %{customdata[0]}<br>"
                            f"Severity: {severity.title()}<extra></extra>"
                        ),
                    )
                )
            title = f"Security Events Timeline (Grouped into {bucket} windows)"
        else:
            fig = px.scatter(
                df,
                x="timestamp",
                y="event_type",
                color="severity",
                title="Security Events Timeline",
                labels={"timestamp": "Time", "event_type": "Event Type", "severity": "Severity"},
                color_discrete_map=severity_colors,
                category_orders={"event_type": category_order, "severity": ["critical", "high", "medium", "low", "unknown"]},
            )
            fig.update_traces(
                marker={"size": 14, "line": {"width": 1.5, "color": "#081120"}, "opacity": 0.95},
                hovertemplate="<b>%{y}</b><br>Time: %{x}<br><extra></extra>",
            )
            title = "Security Events Timeline"
        fig.update_layout(
            height=520,
            margin={"l": 40, "r": 24, "t": 72, "b": 60},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(4, 18, 35, 0.55)",
            font={"color": "#eef7ff", "size": 14},
            title={"text": title, "x": 0.04, "font": {"size": 24, "color": "#f8fbff"}},
            legend={
                "orientation": "h",
                "yanchor": "bottom",
                "y": 1.02,
                "xanchor": "right",
                "x": 1.0,
                "title": {"text": ""},
                "font": {"size": 13, "color": "#d7e9ff"},
            },
            xaxis={
                "showgrid": True,
                "gridcolor": "rgba(157, 188, 230, 0.18)",
                "tickfont": {"size": 13, "color": "#d7e9ff"},
                "title_font": {"size": 16, "color": "#b9d6f2"},
                "tickformat": "%H:%M\n%b %d",
                "zeroline": False,
            },
            yaxis={
                "showgrid": True,
                "gridcolor": "rgba(157, 188, 230, 0.18)",
                "tickfont": {"size": 14, "color": "#d7e9ff"},
                "title_font": {"size": 16, "color": "#b9d6f2"},
                "categoryorder": "array",
                "categoryarray": category_order,
                "automargin": True,
            },
            hoverlabel={"bgcolor": "#081120", "font": {"color": "#eef7ff", "size": 13}},
        )
        return fig


async def main():
    investigator = CybersecurityIncidentInvestigator(model_name="gpt-4o-mini")
    dashboard = IncidentDashboard(investigator)
    ui = dashboard.create_ui()
    ui.launch(server_name="127.0.0.1", server_port=7860, share=False)


if __name__ == "__main__":
    asyncio.run(main())
