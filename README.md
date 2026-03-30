# Autonomous Cybersecurity Incident Investigator

An LLM-assisted cybersecurity investigation system with detector, investigator, and responder agents, local persistence, dashboard monitoring, guardrails, and embedding-based RAG over historical incidents.

## What It Does

- Ingests security events into a local SQLite database
- Detects suspicious activity with rule-based logic plus LLM-assisted anomaly detection
- Investigates incidents with retrieved historical context, threat evidence, and schema-validated analysis
- Recommends response actions using past similar cases and validated response plans
- Displays incidents, timelines, and actions in a local Gradio dashboard

## Core Features

- Multi-stage agent pipeline: Detector -> Investigator -> Responder
- Embedding-based RAG over:
  - historical security events
  - previous investigations
  - prior response actions
- ChromaDB-backed vector storage when available, with safe fallback behavior for offline/test mode
- Guardrails for:
  - strict structured LLM outputs
  - normalized severity / priority / status fields
  - bounded prompt and response sizes
  - fallback behavior when LLM output is invalid
- Local deterministic embedding fallback for offline use and tests
- Automated tests for each agent stage and the app flow

## Architecture

High-level flow:

`Security Events -> Detector -> RAG lookup -> Investigator -> RAG lookup -> Responder -> SQLite -> Dashboard`

Main components:

- [main.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\main.py)
  - orchestrates the pipeline and serves the dashboard
- [security_db.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\security_db.py)
  - persists events, investigations, and response actions
- [detector.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\detector.py)
  - rule-based and LLM-assisted detection with MCP enrichment
- [investigator.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\investigator.py)
  - evidence gathering and incident analysis
- [responder.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\responder.py)
  - containment and remediation planning with analyst-controlled automation
- [rag.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\rag.py)
  - embedding index and similarity search
- [agent_schemas.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\agent_schemas.py)
  - structured validation for all LLM outputs
- [guardrails.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\guardrails.py)
  - normalization and safety constraints
- [demo_data.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\demo_data.py)
  - generated attack events and historical RAG test cases

Architecture PDF:

- [architecture.pdf](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\architecture.pdf)

## Project Structure

```text
cybersecurity_incident_investigator/
├── main.py
├── security_db.py
├── detector.py
├── investigator.py
├── responder.py
├── rag.py
├── llm_agent.py
├── agent_schemas.py
├── guardrails.py
├── demo_data.py
├── simulation_attack.py
├── test_system.py
├── setup.py
├── logs_server.py
├── network_server.py
├── security_templates.py
├── generate_architecture_pdf.py
├── architecture.pdf
└── tests/
```

## Requirements

- Python available through `uv` or a local Python install
- Optional: OpenAI API key for live LLM analysis and OpenAI embeddings

Dependencies are listed in [requirements.txt](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\requirements.txt).

## Quick Start

1. Open a terminal in:

   `C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator`

2. Install dependencies:

```powershell
uv pip install -r requirements.txt
```

Or:

```powershell
pip install -r requirements.txt
```

3. Create or update `.env`:

```env
LOGS_DB_PATH=C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\security_logs.db
OPENAI_API_KEY=your_openai_api_key_here
```

4. Run setup:

```powershell
uv run --no-project python setup.py
```

5. Launch the dashboard:

```powershell
uv run --no-project python main.py
```

6. Open:

[http://127.0.0.1:7860](http://127.0.0.1:7860)

## LLM and RAG Modes

### With `OPENAI_API_KEY`

- LLM analysis is enabled
- OpenAI embeddings are used for semantic retrieval in ChromaDB
- detector / investigator / responder use validated LLM JSON outputs

### Without `OPENAI_API_KEY`

- The system remains usable
- deterministic fallback investigation/response logic is used
- local deterministic embeddings still power RAG for tests and offline runs

## Running Simulations

### Basic Smoke Test

```powershell
uv run --no-project python test_system.py
```

This seeds sample events and runs the basic pipeline.

### Advanced Attack Simulation

```powershell
uv run --no-project python simulation_attack.py
```

This generates a richer multi-stage attack scenario and exercises the detector, investigator, and responder flow.

### Historical RAG Cases

Historical similar incidents are generated from [demo_data.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\demo_data.py) through `seed_historical_rag_cases(...)`. These are used to test semantic retrieval for similar attack patterns.

## Testing

Run the automated suite:

```powershell
uv run --no-project python -m unittest discover -s tests -v
```

Test coverage includes:

- detector stage
- investigator stage
- responder stage
- embedding-based RAG
- dashboard / app flow

## RAG Design

The RAG system in [rag.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\rag.py) indexes:

- `SecurityEvent`
- `InvestigationResult`
- `ResponseAction`

It stores embeddings in ChromaDB when available and keeps a local fallback index for offline/test execution.

This allows the system to:

- see a new attack
- search for semantically similar historical incidents
- retrieve how those incidents were investigated
- retrieve what responses were recommended previously
- ground the current analysis and response plan on prior cases

## Guardrails

Guardrails are implemented through:

- [guardrails.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\guardrails.py)
- [agent_schemas.py](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\agent_schemas.py)

They provide:

- prompt length limits
- response text clamping
- normalized severity and priority values
- action/status validation
- fallback behavior on invalid LLM output

The project now includes analyst-controlled simulated automation:

- analysts approve actions in the dashboard
- approved actions can be executed through a safe local playbook runner
- execution updates action status/results in the database

It still does not perform real destructive network or system changes on the host machine.

## Useful Commands

Run setup:

```powershell
uv run --no-project python setup.py
```

Run dashboard:

```powershell
uv run --no-project python main.py
```

Run simulation:

```powershell
uv run --no-project python simulation_attack.py
```

Run smoke test:

```powershell
uv run --no-project python test_system.py
```

Run tests:

```powershell
uv run --no-project python -m unittest discover -s tests -v
```

Regenerate the architecture PDF:

```powershell
uv run --no-project python generate_architecture_pdf.py
```

## Notes

- The default local database file is [security_logs.db](C:\Users\Lenovo\Documents\tests\cybersecurity_incident_investigator\security_logs.db), regardless of the folder you launch the app from
- Simulations write demo data into the configured database
- If you want clean separation between demo and real runs, use a different `LOGS_DB_PATH`

## Future Improvements

- explicit RAG index rebuild command
- richer multi-page architecture PDF
- human approval workflow for high-impact response plans
- external SIEM / log ingestion connectors
- case management and analyst notes
