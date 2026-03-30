#!/usr/bin/env python3
"""
Manual smoke test script for the Cybersecurity Incident Investigator system.
"""

import asyncio

from demo_data import build_basic_demo_events, seed_events
from security_db import SecurityDatabase


async def create_sample_data(db: SecurityDatabase):
    print("Creating sample security data...")
    events = build_basic_demo_events()
    event_ids = seed_events(db, events)
    print(f"Created {len(event_ids)} sample security events")
    return events


async def test_detection(db: SecurityDatabase):
    print("\nTesting detection pipeline...")
    from detector import DetectorAgent

    detector = DetectorAgent(db=db)
    detections = await detector.run_detection_pipeline(hours_back=1)
    print(f"Detected {len(detections)} potential security incidents")
    return detections


async def test_investigation(db: SecurityDatabase, detections):
    print("\nTesting investigation pipeline...")
    from investigator import InvestigatorAgent

    if not detections:
        return []

    investigator = InvestigatorAgent(db=db)
    investigations = await investigator.investigate_batch(detections)
    print(f"Completed {len(investigations)} investigations")
    return investigations


async def test_response(db: SecurityDatabase, investigations):
    print("\nTesting response pipeline...")
    from responder import ResponderAgent

    if not investigations:
        return {}

    responder = ResponderAgent(db=db)
    responses = await responder.respond_to_batch(investigations)
    print(f"Generated {sum(len(actions) for actions in responses.values())} response actions")
    return responses


async def test_full_pipeline(db: SecurityDatabase):
    print("\nTesting full investigation pipeline...")
    from main import CybersecurityIncidentInvestigator

    investigator = CybersecurityIncidentInvestigator(db=db)
    result = await investigator.run_full_investigation_pipeline(hours_back=1)
    print(f"Status: {result['status']}")
    return result


async def main():
    print("Cybersecurity Incident Investigator - System Test")
    print("=" * 60)
    db = SecurityDatabase()
    await create_sample_data(db)
    detections = await test_detection(db)
    investigations = await test_investigation(db, detections)
    await test_response(db, investigations)
    await test_full_pipeline(db)
    print("\nSystem test completed successfully")


if __name__ == "__main__":
    asyncio.run(main())
