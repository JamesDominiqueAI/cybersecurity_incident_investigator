#!/usr/bin/env python3
"""
Setup script for the Cybersecurity Incident Investigator system.
"""

import json
import os

from security_db import SecurityDatabase


def setup_directories():
    print("Creating directories...")
    for directory in ["./memory", "./logs", "./tests", "./.chroma"]:
        os.makedirs(directory, exist_ok=True)
        print(f"  ready: {directory}")


def setup_database():
    print("Setting up database...")
    db = SecurityDatabase()
    db.get_events(limit=1)
    print("  database initialized successfully")


def create_env_file():
    print("Creating .env file...")
    env_file = ".env"
    env_content = """# Cybersecurity Incident Investigator Configuration
LOGS_DB_PATH=./security_logs.db
OPENAI_API_KEY=your_openai_api_key_here
"""
    if not os.path.exists(env_file):
        with open(env_file, "w", encoding="utf-8") as handle:
            handle.write(env_content)
        print("  created .env")
    else:
        print("  .env already exists")


def create_sample_config():
    print("Creating configuration file...")
    config = {
        "system": {
            "name": "Autonomous Cybersecurity Incident Investigator",
            "version": "1.1.0",
            "guardrails": {
                "max_prompt_chars": 12000,
                "llm_schema_validation": True,
                "auto_execute_response_actions": False,
            },
        },
        "agents": {
            "detector": {"model": "gpt-4o-mini", "deduplicate_findings": True},
            "investigator": {"model": "gpt-4o-mini", "analysis_depth": "structured"},
            "responder": {"model": "gpt-4o-mini", "response_mode": "advisory_only"},
        },
    }
    with open("config.json", "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
    print("  created config.json")


def verify_installation():
    print("Verifying installation...")
    required_files = [
        "README.md",
        "requirements.txt",
        "main.py",
        "test_system.py",
        "security_db.py",
        "detector.py",
        "investigator.py",
        "responder.py",
        "logs_server.py",
        "network_server.py",
        "security_templates.py",
        "demo_data.py",
        "rag.py",
        "guardrails.py",
        "agent_schemas.py",
        "setup.py",
    ]
    missing = [path for path in required_files if not os.path.exists(path)]
    if missing:
        print("  missing files:")
        for path in missing:
            print(f"   - {path}")
        return False
    print("  all required files present")
    return True


def print_usage_instructions():
    print("\nSetup completed successfully")
    print("1. Install dependencies with `uv pip install -r requirements.txt` or `pip install -r requirements.txt`")
    print("2. Put your OpenAI API key in `.env` if you want live LLM analysis")
    print("3. Run `uv run --no-project python -m unittest discover -s tests -v` for automated checks")
    print("4. Run `uv run --no-project python main.py` to launch the dashboard")


async def main():
    print("Cybersecurity Incident Investigator - Setup")
    print("=" * 60)
    setup_directories()
    setup_database()
    create_env_file()
    create_sample_config()
    if verify_installation():
        print_usage_instructions()
    else:
        print("\nSetup incomplete. Please review the missing files above.")


if __name__ == "__main__":
    import asyncio

    asyncio.run(main())
