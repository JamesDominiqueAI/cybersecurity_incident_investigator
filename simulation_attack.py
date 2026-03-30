#!/usr/bin/env python3
"""
Advanced Attack Simulation for the Cybersecurity Incident Investigator.
This script uses reusable demo data builders instead of embedding mock logic inline.
"""

import asyncio

from demo_data import seed_advanced_attack
from guardrails import assess_prompt_injection_risk
from security_db import SecurityDatabase


async def simulate_advanced_attack():
    print("ADVANCED CYBER ATTACK SIMULATION")
    print("=" * 60)
    db = SecurityDatabase()
    phases = seed_advanced_attack(db)
    total_events = sum(len(events) for events in phases.values())
    print(f"Generated {total_events} demo events across {len(phases)} phases")
    prompt_injection_report = assess_prompt_injection_risk(
        [
            event.model_dump(mode="json")
            for event in phases.get("prompt_injection", [])
        ],
        path="simulation.prompt_injection",
    )
    if prompt_injection_report["finding_count"]:
        print("Prompt-injection simulation events generated:")
        print(prompt_injection_report)
    return phases


async def run_detection_analysis():
    print("\nRUNNING DETECTION ANALYSIS")
    print("=" * 60)
    from detector import DetectorAgent

    detector = DetectorAgent(db=SecurityDatabase())
    detections = await detector.run_detection_pipeline(hours_back=2)
    summary = {}
    for detection in detections:
        summary[detection.event_type] = summary.get(detection.event_type, 0) + 1
    return detections, summary


async def run_investigation_analysis(detections):
    print("\nRUNNING INVESTIGATION ANALYSIS")
    print("=" * 60)
    from investigator import InvestigatorAgent

    if not detections:
        return []

    investigator = InvestigatorAgent(db=SecurityDatabase())
    return await investigator.investigate_batch(detections)


async def run_response_analysis(investigations):
    print("\nRUNNING RESPONSE ANALYSIS")
    print("=" * 60)
    from responder import ResponderAgent

    if not investigations:
        return {}

    responder = ResponderAgent(db=SecurityDatabase())
    return await responder.respond_to_batch(investigations)


async def main():
    await simulate_advanced_attack()
    detections, summary = await run_detection_analysis()
    investigations = await run_investigation_analysis(detections)
    responses = await run_response_analysis(investigations)

    print("\nSIMULATION SUMMARY")
    print("=" * 60)
    print(f"Detections: {len(detections)}")
    print(f"Investigations: {len(investigations)}")
    print(f"Response actions: {sum(len(actions) for actions in responses.values())}")
    for event_type, count in summary.items():
        print(f"  {event_type}: {count}")


if __name__ == "__main__":
    asyncio.run(main())
