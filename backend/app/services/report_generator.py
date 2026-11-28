"""Professional Forensic Report Generator (Module J) — PDF (fpdf2), JSON, and CSV."""
import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from fpdf import FPDF
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    EvidenceItem,
    ForensicArtifact,
    Hypothesis,
    Investigation,
    TimelineEvent,
)
from app.services.audit import record_audit
from app.services.graph_engine import build_knowledge_graph


def _safe_text(val: Any) -> str:
    """Sanitize Unicode characters for Helvetica Latin-1 PDF output cleanly."""
    s = str(val or "")
    return s.encode("latin-1", errors="replace").decode("latin-1")


def _write_block(pdf: FPDF, text: str, line_h: float = 5.0) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, line_h, _safe_text(text), wrapmode="CHAR")


def assemble_report_payload(db: Session, investigation: Investigation) -> Dict[str, Any]:
    """Collect full evidence-grounded investigation dataset for export."""
    evidence = db.query(EvidenceItem).filter(EvidenceItem.investigation_id == investigation.id).all()
    artifacts = db.query(ForensicArtifact).filter(ForensicArtifact.investigation_id == investigation.id).all()
    timeline = (
        db.query(TimelineEvent)
        .filter(TimelineEvent.investigation_id == investigation.id)
        .order_by(TimelineEvent.timestamp_utc.asc())
        .all()
    )
    hypotheses = (
        db.query(Hypothesis)
        .filter(Hypothesis.investigation_id == investigation.id)
        .order_by(Hypothesis.score.desc())
        .all()
    )
    graph = build_knowledge_graph(db, investigation)

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "classification_banner": "DEMONSTRATION DATA (SYNTHETIC)" if investigation.is_demo else "FORENSIC INVESTIGATION REPORT",
        "investigation": {
            "id": investigation.id,
            "title": investigation.title,
            "description": investigation.description,
            "incident_type": investigation.incident_type,
            "investigator": investigation.investigator,
            "status": investigation.status,
            "progress": investigation.progress,
            "is_demo": investigation.is_demo,
            "created_at": investigation.created_at.isoformat(),
        },
        "evidence": [
            {
                "id": e.id,
                "filename": e.original_filename,
                "type": e.evidence_type,
                "size_bytes": e.file_size_bytes,
                "sha256_initial": e.sha256_initial,
                "sha256_verified": e.sha256_verified,
                "integrity_status": e.integrity_status,
                "source": e.evidence_source,
                "acquisition_date": e.acquisition_date.isoformat(),
            }
            for e in evidence
        ],
        "artifacts": [
            {
                "id": a.id,
                "type": a.artifact_type,
                "path": a.original_path,
                "timestamp_utc": a.timestamp_utc.isoformat() if a.timestamp_utc else None,
                "extraction_tool": a.extraction_tool,
                "confidence": a.confidence,
                "suspicious": a.suspicious_flag,
                "suspicious_reason": a.suspicious_reason,
                "limitations": a.limitations,
                "correlation_group": a.correlation_group,
            }
            for a in artifacts
        ],
        "timeline": [
            {
                "id": t.id,
                "timestamp_utc": t.timestamp_utc.isoformat(),
                "original_timestamp_raw": t.original_timestamp_raw,
                "original_timezone": t.original_timezone,
                "event_type": t.event_type,
                "user": t.user_account,
                "severity": t.severity,
                "title": t.title,
                "artifact_id": t.artifact_id,
                "inconsistency_flag": t.inconsistency_flag,
                "inconsistency_detail": t.inconsistency_detail,
            }
            for t in timeline
        ],
        "knowledge_graph_summary": graph.stats,
        "hypotheses": [
            {
                "id": h.id,
                "title": h.title,
                "status": h.status,
                "score": h.score,
                "confidence_label": h.confidence_label,
                "supporting_artifact_ids": h.supporting_artifact_ids,
                "contradicting_artifact_ids": h.contradicting_artifact_ids,
                "missing_evidence": h.missing_evidence,
                "dependent_artifact_clusters": h.dependent_artifact_clusters,
                "reasoning_summary": h.reasoning_summary,
                "limitations": h.limitations,
            }
            for h in hypotheses
        ],
    }


def generate_pdf_report(db: Session, investigation: Investigation, actor: str = "DFIR Analyst") -> Path:
    """Render a multi-section forensic PDF report with explicit artifact citations."""
    data = assemble_report_payload(db, investigation)
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _safe_text(f"AEGIS-FORGE: {data['classification_banner']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _safe_text(f"Generated UTC: {data['generated_at_utc']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    inv = data["investigation"]
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Investigation Metadata", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    for line in [
        f"Case ID: {inv['id']} | Status: {inv['status']} ({inv['progress']}%)",
        f"Title: {inv['title']}",
        f"Incident Type: {inv['incident_type']} | Investigator: {inv['investigator']}",
        f"Description: {inv['description']}",
    ]:
        _write_block(pdf, line)
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Evidence Acquisition & Integrity Verification", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    if not data["evidence"]:
        pdf.cell(0, 6, "No evidence registered.", new_x="LMARGIN", new_y="NEXT")
    for e in data["evidence"]:
        _write_block(
            pdf,
            f"[{e['id']}] {e['filename']} ({e['type']}, {e['size_bytes']} bytes) | "
            f"Status: {e['integrity_status'].upper()} | SHA-256: {e['sha256_initial']}",
        )
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"3. Extracted Artifacts ({len(data['artifacts'])})", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for a in data["artifacts"][:25]:
        flag = "[SUSPICIOUS] " if a["suspicious"] else ""
        _write_block(
            pdf,
            f"{flag}[{a['id']}] ({a['type']}) {a['path']} | TS: {a['timestamp_utc'] or 'N/A'} | "
            f"Tool: {a['extraction_tool']} | Conf: {a['confidence']}",
        )
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"4. Forensic Timeline ({len(data['timeline'])} Events)", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for t in data["timeline"][:25]:
        anom = "[INCONSISTENCY] " if t["inconsistency_flag"] else ""
        _write_block(
            pdf,
            f"{anom}{t['timestamp_utc']} [{t['severity'].upper()}] {t['title']} "
            f"(Ref: {t['artifact_id'] or 'N/A'})",
        )
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "5. Knowledge Graph Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    gs = data["knowledge_graph_summary"]
    _write_block(
        pdf,
        f"Nodes: {gs['total_nodes']} (Suspicious: {gs['suspicious_nodes']}) | "
        f"Edges: {gs['total_edges']} (Confirmed: {gs['confirmed_edges']}, Inferred: {gs['inferred_edges']})",
    )
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "6. Competing Hypotheses, Reasoning & Limitations", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for h in data["hypotheses"]:
        _write_block(
            pdf,
            f"[{h['id']}] {h['title']} | Status: {h['status'].upper()} | Score: {h['score']} ({h['confidence_label']})\n"
            f"  Supporting IDs: {', '.join(h['supporting_artifact_ids']) or 'None'}\n"
            f"  Contradicting IDs: {', '.join(h['contradicting_artifact_ids']) or 'None'}\n"
            f"  Missing Evidence: {'; '.join(h['missing_evidence']) or 'None'}\n"
            f"  Reasoning: {h['reasoning_summary']}\n"
            f"  Limitations: {h['limitations']}",
        )
        pdf.ln(1)

    out_path = settings.reports_dir / f"{investigation.id}_forensic_report.pdf"
    pdf.output(str(out_path))

    record_audit(
        db,
        action="report_generated_pdf",
        actor=actor,
        investigation_id=investigation.id,
        target_type="report",
        target_id=out_path.name,
        details={"path": str(out_path)},
    )
    db.commit()
    return out_path


def generate_csv_export(db: Session, investigation: Investigation) -> str:
    """Export timeline & artifact citations as CSV."""
    data = assemble_report_payload(db, investigation)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["record_kind", "id", "timestamp_utc", "type_or_severity", "path_or_title", "artifact_ref", "details"])
    for a in data["artifacts"]:
        writer.writerow(["artifact", a["id"], a["timestamp_utc"] or "", a["type"], a["path"], a["id"], a["suspicious_reason"] or a["limitations"]])
    for t in data["timeline"]:
        writer.writerow(["timeline", t["id"], t["timestamp_utc"], t["severity"], t["title"], t["artifact_id"] or "", t["inconsistency_detail"]])
    return buf.getvalue()


def generate_json_export(db: Session, investigation: Investigation) -> str:
    data = assemble_report_payload(db, investigation)
    return json.dumps(data, indent=2)
