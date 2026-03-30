import asyncio

from demo_data import seed_events, build_basic_demo_events
from main import CybersecurityIncidentInvestigator, IncidentDashboard
from rag import LocalHashEmbedder
from security_db import InvestigationResult, ResponseAction
from tests.test_helpers import DatabaseTestCase


class UnavailableLLM:
    available = False


class AppFlowTests(DatabaseTestCase):
    def test_full_pipeline_runs_with_fallbacks(self):
        seed_events(self.db, build_basic_demo_events())
        app = CybersecurityIncidentInvestigator(db=self.db)
        app.detector.llm = UnavailableLLM()
        app.investigator.llm = UnavailableLLM()
        app.responder.llm = UnavailableLLM()
        app.detector.retriever.embedder = LocalHashEmbedder()
        app.investigator.retriever.embedder = LocalHashEmbedder()
        app.responder.retriever.embedder = LocalHashEmbedder()

        result = asyncio.run(app.run_full_investigation_pipeline(hours_back=2))

        self.assertIn(result["status"], {"incidents_found", "no_incidents"})
        self.assertIn("summary", result)
        self.assertGreaterEqual(result["summary"]["total_detections"], 0)

    def test_dashboard_refresh_returns_renderable_shapes(self):
        seed_events(self.db, build_basic_demo_events())
        app = CybersecurityIncidentInvestigator(db=self.db)
        app.detector.llm = UnavailableLLM()
        app.investigator.llm = UnavailableLLM()
        app.responder.llm = UnavailableLLM()
        app.detector.retriever.embedder = LocalHashEmbedder()
        app.investigator.retriever.embedder = LocalHashEmbedder()
        app.responder.retriever.embedder = LocalHashEmbedder()
        dashboard = IncidentDashboard(app)

        stats_html, incidents, chart, responses = dashboard.refresh_dashboard()

        self.assertIn("Events", stats_html)
        self.assertIsInstance(incidents, list)
        self.assertIsNotNone(chart)
        self.assertIsInstance(responses, list)

    def test_auto_execute_skips_review_gated_incidents(self):
        app = CybersecurityIncidentInvestigator(db=self.db)
        investigation = InvestigationResult(
            event_id=1,
            timestamp="2026-03-26T10:00:00",
            investigator_name="LLM Investigator",
            analysis_summary="Investigation requires human review.",
            threat_assessment="high",
            affected_assets=["10.0.0.10"],
            attack_vector="prompt_injection_attempt",
            confidence_score=0.9,
            investigation_details={"review_gate": {"required": True}},
        )
        investigation.id = self.db.insert_investigation(investigation)
        action = ResponseAction(
            investigation_id=investigation.id,
            timestamp="2026-03-26T10:05:00",
            action_type="containment",
            action_description="Review before automation",
            priority="high",
            status="pending",
            assigned_to="Senior SOC Analyst",
        )
        action.id = self.db.insert_response_action(action)

        message = app.auto_execute_high_priority("SOC Analyst")

        self.assertIn("Review-gated incidents require analyst handling", message)
