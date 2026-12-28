import csv
import io
import json
from typing import Any

from fpdf import FPDF


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _latin1_safe(value: object) -> str:
    # Normalize text for built-in PDF core fonts without raising encoding errors.
    text = "" if value is None else str(value)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _format_dt(value: Any) -> str:
    if value is None:
        return "N/A"
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def cvss_severity_label(cvss_score: float | None) -> str:
    if cvss_score is None:
        return "N/A"
    if cvss_score >= 9.0:
        return "Critical"
    if cvss_score >= 7.0:
        return "High"
    if cvss_score >= 4.0:
        return "Medium"
    if cvss_score > 0.0:
        return "Low"
    return "None"


def generate_csv_report(
    scan: Any,
    target: Any,
    findings: list[Any],
) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "scan_id",
            "target_label",
            "target_type",
            "target_value",
            "cve_id",
            "scan_status",
            "started_at",
            "finished_at",
            "finding_id",
            "finding_status",
            "cvss_score",
            "severity",
            "evidence",
            "remediation",
        ]
    )

    base_row = [
        _get(scan, "id", ""),
        _get(target, "label", ""),
        _get(target, "type", ""),
        _get(target, "value", ""),
        _get(scan, "cve_id") or "",
        _get(scan, "status", ""),
        _format_dt(_get(scan, "started_at")),
        _format_dt(_get(scan, "finished_at")),
    ]

    if not findings:
        writer.writerow(base_row + ["", "No Findings", "", "N/A", "", ""])
    else:
        for finding in findings:
            cvss = _get(finding, "cvss_score")
            evidence = _get(finding, "evidence_json")
            evidence_str = json.dumps(evidence) if evidence is not None else ""
            writer.writerow(
                base_row
                + [
                    _get(finding, "id", ""),
                    _get(finding, "status", ""),
                    "" if cvss is None else cvss,
                    cvss_severity_label(cvss),
                    evidence_str,
                    _get(finding, "remediation") or "",
                ]
            )

    return buffer.getvalue().encode("utf-8")


def _pdf_section_heading(pdf: FPDF, title: str) -> None:
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, _latin1_safe(title), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=10)


def _pdf_line(pdf: FPDF, text: str, line_height: float = 6) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, line_height, _latin1_safe(text), new_x="LMARGIN", new_y="NEXT")


def generate_pdf_report(
    scan: Any,
    target: Any,
    findings: list[Any],
) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.set_x(pdf.l_margin)
    pdf.cell(
        pdf.epw,
        10,
        _latin1_safe("Breach Point - Vulnerability Assessment Report"),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    _pdf_section_heading(pdf, "Target Information")
    _pdf_line(pdf, f"Label: {_get(target, 'label', 'N/A')}")
    _pdf_line(pdf, f"Target Value: {_get(target, 'value', 'N/A')}")
    _pdf_line(pdf, f"Target Type: {_get(target, 'type', 'N/A')}")
    _pdf_line(pdf, f"Authorized: {_get(target, 'authorized', False)}")

    _pdf_section_heading(pdf, "Assessment Summary")
    _pdf_line(pdf, f"Scan ID: {_get(scan, 'id', 'N/A')}")
    _pdf_line(pdf, f"Target CVE: {_get(scan, 'cve_id') or 'N/A'}")
    _pdf_line(pdf, f"Status: {_get(scan, 'status', 'N/A')}")
    _pdf_line(pdf, f"Started At: {_format_dt(_get(scan, 'started_at'))}")
    _pdf_line(pdf, f"Finished At: {_format_dt(_get(scan, 'finished_at'))}")

    scan_result = _get(scan, "scan_result_json") or {}
    hosts = scan_result.get("hosts") or []
    if hosts:
        _pdf_section_heading(pdf, "Discovered Hosts & Services")
        for host in hosts:
            host_label = host.get("hostname") or host.get("ip", "unknown")
            _pdf_line(
                pdf,
                f"Host: {host.get('ip', 'unknown')} ({host_label}) - State: {host.get('state', 'unknown')}",
            )
            for svc in host.get("services") or []:
                product = " ".join(
                    part for part in [svc.get("product"), svc.get("version")] if part
                )
                details = f" - {product}" if product else ""
                _pdf_line(
                    pdf,
                    f"  * {svc.get('port')}/{svc.get('protocol')} "
                    f"[{svc.get('state')}] {svc.get('service') or 'unknown'}{details}",
                    line_height=5,
                )

    _pdf_section_heading(pdf, "Findings & Remediation")
    if not findings:
        _pdf_line(pdf, "No vulnerability findings recorded for this scan.")
    else:
        for idx, finding in enumerate(findings, start=1):
            cvss = _get(finding, "cvss_score")
            severity = cvss_severity_label(cvss)
            cvss_text = "N/A" if cvss is None else f"{cvss} ({severity})"

            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 11)
            _pdf_line(
                pdf,
                f"{idx}. Finding #{_get(finding, 'id', idx)} | "
                f"Status: {_get(finding, 'status', 'unknown')} | CVSS: {cvss_text}",
                line_height=7,
            )
            pdf.set_font("Helvetica", size=10)

            remediation = _get(finding, "remediation")
            if remediation:
                _pdf_line(pdf, f"Remediation: {remediation}")

            evidence = _get(finding, "evidence_json")
            if evidence is not None:
                evidence_text = json.dumps(evidence, indent=2)
                _pdf_line(pdf, f"Supporting Evidence:\n{evidence_text}", line_height=5)

    return bytes(pdf.output())
