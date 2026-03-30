from pathlib import Path


OUTPUT = Path("architecture.pdf")


def escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_pdf(lines: list[str]) -> bytes:
    page_width = 612
    page_height = 792
    left_margin = 50
    top_y = 750
    line_height = 14

    content_lines = ["BT", "/F1 11 Tf"]
    y = top_y
    for line in lines:
        if y < 50:
            break
        safe = escape_pdf_text(line)
        content_lines.append(f"1 0 0 1 {left_margin} {y} Tm ({safe}) Tj")
        y -= line_height
    content_lines.append("ET")
    content = "\n".join(content_lines).encode("latin-1", errors="replace")

    objects = []
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj")
    objects.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj")
    objects.append(
        f"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width} {page_height}] "
        f"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj".encode("latin-1")
    )
    objects.append(b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj")
    objects.append(
        f"5 0 obj << /Length {len(content)} >> stream\n".encode("latin-1")
        + content
        + b"\nendstream endobj"
    )

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
        pdf.extend(b"\n")

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("latin-1"))
    pdf.extend(
        (
            f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("latin-1")
    )
    return bytes(pdf)


def main():
    lines = [
        "Cybersecurity Incident Investigator - Architecture",
        "",
        "1. Ingestion Layer",
        "   - Security events are written into SQLite via SecurityDatabase.",
        "   - Demo and simulation data come from demo_data.py and simulation_attack.py.",
        "",
        "2. Detection Layer",
        "   - detector.py runs rule-based detection first.",
        "   - It also performs LLM-assisted anomaly detection with schema validation.",
        "   - Detection outputs are normalized into DetectionResult objects.",
        "",
        "3. RAG Layer",
        "   - rag.py indexes events, investigations, and response actions.",
        "   - It stores embeddings in the local SQLite database.",
        "   - OpenAI embeddings are used when configured; otherwise a local deterministic",
        "     embedder is used for offline and test operation.",
        "   - Similarity search is cosine-based and returns semantically related cases.",
        "",
        "4. Investigation Layer",
        "   - investigator.py gathers related events, threat intel, network evidence,",
        "     and retrieved historical cases from the RAG layer.",
        "   - LLM output is validated through Pydantic schemas before persistence.",
        "   - Fallback investigation logic is used if the model output is invalid.",
        "",
        "5. Response Layer",
        "   - responder.py retrieves similar historical investigations and actions.",
        "   - It asks the LLM for containment, eradication, recovery, and prevention actions.",
        "   - Outputs are schema-validated and persisted as ResponseAction records.",
        "",
        "6. Guardrails",
        "   - guardrails.py clamps prompt text and normalizes severity, priority,",
        "     status, and action types.",
        "   - agent_schemas.py enforces structured output contracts.",
        "   - Auto-execution is not performed; the system remains advisory.",
        "",
        "7. Presentation Layer",
        "   - main.py orchestrates the pipeline and serves a Gradio dashboard.",
        "   - The dashboard reads from SQLite and shows incidents, timelines, and responses.",
        "",
        "8. Testing",
        "   - tests/ covers detector, investigator, responder, app flow, and RAG.",
        "   - Historical attack data is generated to verify embedding retrieval.",
        "",
        "Primary Flow:",
        "Events -> Detector -> RAG lookup -> Investigator -> RAG lookup -> Responder",
        "-> SQLite persistence -> Dashboard",
    ]
    OUTPUT.write_bytes(build_pdf(lines))
    print(f"Wrote {OUTPUT.resolve()}")


if __name__ == "__main__":
    main()
