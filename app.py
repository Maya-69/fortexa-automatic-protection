import os
import re
import uuid
import json
import ipaddress
from io import BytesIO
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock, Thread
from zipfile import ZIP_DEFLATED, ZipFile
from xml.sax.saxutils import escape as xml_escape
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request, send_file

import ai_engine
import analyzer
import compliance
import defense
import parser
import recon
import scanner
import simulator

app = Flask(__name__)

DATA_ROOT = Path("data")
RUNS_ROOT = DATA_ROOT / "runs"

runtime_state = {
    "last_scan": None,
    "last_parsed": None,
    "last_analysis": None,
    "last_compliance": None,
    "last_ai": None,
    "last_simulation": None,
    "last_defense": None,
    "last_run_id": None,
    "last_run_dir": None,
    "scan_status": "idle",
}

scan_cancel_event = Event()
scan_control_lock = Lock()
assessment_jobs: dict[str, dict] = {}
assessment_lock = Lock()


def make_run_id(target: str) -> str:
    """Create a stable per-scan folder name from time + target host."""
    host = target.replace("http://", "").replace("https://", "")
    host = host.split("/")[0] or "target"
    host = re.sub(r"[^a-zA-Z0-9._-]+", "_", host)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}_{host}"


def write_stage_artifact(run_id: str, stage_name: str, data: dict) -> Path:
    """Store one stage result inside the per-run folder and return the path."""
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = run_dir / f"{stage_name}.json"
    artifact_path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return artifact_path


def _json_block(value: object) -> list[str]:
    return json.dumps(value, indent=2, default=str).splitlines() or [""]


def _xml_text_safe(value: object) -> str:
    text = str(value or "")
    filtered_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if code in (0x09, 0x0A, 0x0D) or (0x20 <= code <= 0xD7FF) or (0xE000 <= code <= 0xFFFD) or (0x10000 <= code <= 0x10FFFF):
            filtered_chars.append(ch)
        else:
            filtered_chars.append(" ")

    return xml_escape("".join(filtered_chars))


def _docx_paragraph(text: str, *, bold: bool = False, size: int | None = None) -> str:
    size_xml = f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>' if size else ""
    bold_xml = "<w:b/>" if bold else ""
    return (
        "<w:p><w:pPr><w:spacing w:line=\"300\" w:lineRule=\"auto\" w:after=\"120\"/></w:pPr><w:r><w:rPr>"
        f"{bold_xml}"
        f"{size_xml}"
        "<w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:eastAsia=\"Calibri\" w:cs=\"Calibri\"/>"
        "</w:rPr><w:t xml:space=\"preserve\">"
        f"{_xml_text_safe(text)}"
        "</w:t></w:r></w:p>"
    )


def _docx_heading(text: str, level: int = 1) -> str:
    if level <= 1:
        size = 28
    elif level == 2:
        size = 22
    else:
        size = 18
    return _docx_paragraph(text, bold=True, size=size)


def _docx_code_line(text: str) -> str:
    return (
        "<w:p><w:pPr><w:spacing w:line=\"280\" w:lineRule=\"auto\" w:after=\"40\"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\" w:eastAsia=\"Consolas\" w:cs=\"Consolas\"/>"
        "<w:sz w:val=\"18\"/><w:szCs w:val=\"18\"/></w:rPr><w:t xml:space=\"preserve\">"
        f"{_xml_text_safe(text)}"
        "</w:t></w:r></w:p>"
    )


def _docx_spacer() -> str:
    return "<w:p><w:pPr><w:spacing w:after=\"180\"/></w:pPr></w:p>"


def _preview_text(text: object, limit: int = 220) -> str:
    value = str(text or "").replace("\n", " | ")
    value = " ".join(value.split())
    if not value:
        return "not available"
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _clean_tool_output(text: object) -> str:
    """Keep only printable signal from noisy CLI banners/output."""
    raw = str(text or "")
    if not raw:
        return ""

    # Drop non-printable bytes that often appear from mixed protocol/banner output.
    cleaned = re.sub(r"[^\x09\x0A\x0D\x20-\x7E]", " ", raw)
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]

    compact: list[str] = []
    for line in lines:
        # Skip pure decoration/border lines.
        if re.fullmatch(r"[\W_]{4,}", line):
            continue
        compact.append(line)

    return " | ".join(compact)


def _summarize_tool_output(label: str, text: object) -> str:
    cleaned = _clean_tool_output(text)
    if not cleaned:
        return "not available"

    lowered = cleaned.lower()

    if "wafw00f" in label.lower():
        if "no waf" in lowered or "not behind a waf" in lowered:
            return "No WAF detected by wafw00f"
        waf_match = re.search(r"is behind\s+([^|]+)", cleaned, flags=re.IGNORECASE)
        if waf_match:
            return f"Possible WAF detected: {waf_match.group(1).strip()}"
        if "checking http" in lowered or "sniffing web application firewalls" in lowered:
            return "No clear WAF signature identified by wafw00f"

    if "theharvester" in label.lower():
        if "timed out" in lowered:
            return "Timed out while collecting passive intel"
        if "found" in lowered and ("hosts" in lowered or "emails" in lowered):
            # Keep short success summary when available.
            snippets = []
            for part in cleaned.split(" | "):
                part_lower = part.lower()
                if "found" in part_lower and ("hosts" in part_lower or "emails" in part_lower):
                    snippets.append(part)
            if snippets:
                return "; ".join(snippets[:2])
        return _preview_text(cleaned)

    return _preview_text(cleaned)


def _tool_recon_line(label: str, tool_data: dict | None) -> str:
    if not isinstance(tool_data, dict):
        return f"{label}: no result"

    if not tool_data.get("available", False):
        return f"{label}: unavailable ({_summarize_tool_output(label, tool_data.get('stderr'))})"

    if tool_data.get("success", False):
        output = tool_data.get("stdout") or tool_data.get("stderr")
        return f"{label}: {_summarize_tool_output(label, output)}"

    return f"{label}: failed ({_summarize_tool_output(label, tool_data.get('stderr'))})"


def _docx_recon_summary(report: dict) -> list[str]:
    recon_data = report.get("recon", {}) if isinstance(report.get("recon"), dict) else {}
    tools = recon_data.get("tools", {}) if isinstance(recon_data.get("tools"), dict) else {}
    tls = recon_data.get("tls", {}) if isinstance(recon_data.get("tls"), dict) else {}

    dig_data = tools.get("dig", {}) if isinstance(tools.get("dig"), dict) else {}
    dig_stdout = str(dig_data.get("stdout") or "").strip()
    if dig_data.get("available") and dig_data.get("success"):
        domain_owned = _preview_text(dig_stdout) if dig_stdout else "No A/AAAA answer returned by dig for this host."
    else:
        domain_owned = f"Unable to resolve ownership from dig ({_preview_text(dig_data.get('stderr'))})"

    tls_success = bool(tls.get("success"))
    if tls_success:
        tls_line = (
            f"TLS: enabled | version={tls.get('tls_version') or 'unknown'} | "
            f"cipher={tls.get('cipher') or 'unknown'} | "
            f"subject={_preview_text(tls.get('certificate_subject'))} | "
            f"issuer={_preview_text(tls.get('certificate_issuer'))}"
        )
    else:
        tls_line = f"TLS: unavailable on port 443 for this endpoint ({_preview_text(tls.get('error'))})"

    lines = [
        f"Host: {recon_data.get('host', 'unknown')}",
        f"Normalized URL: {recon_data.get('normalized_url', report.get('target', 'unknown'))}",
        _tool_recon_line("nslookup", tools.get("nslookup")),
        f"dig (domain ownership signals): {domain_owned}",
        _tool_recon_line("whatweb (technology signatures)", tools.get("whatweb")),
        _tool_recon_line("wafw00f (WAF signatures)", tools.get("wafw00f")),
        _tool_recon_line("theHarvester (passive intel)", tools.get("theHarvester")),
        tls_line,
    ]
    return lines


def _is_local_or_private_host(host: str) -> bool:
    candidate = (host or "").strip().lower()
    if candidate in {"localhost", "0.0.0.0", "::1"}:
        return True

    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    return bool(ip.is_loopback or ip.is_private)


def _code_access_context(report: dict) -> dict:
    target = str(report.get("target", ""))
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = (parsed.hostname or "").lower()
    port = parsed.port

    mappings = {
        ("localhost", 5000): "test_targets/simple_flask",
        ("127.0.0.1", 5000): "test_targets/simple_flask",
        ("simple-flask", 5000): "test_targets/simple_flask",
        ("localhost", 5001): "test_targets/vuln_flask",
        ("127.0.0.1", 5001): "test_targets/vuln_flask",
        ("vuln-flask", 5001): "test_targets/vuln_flask",
    }

    mapped_path = mappings.get((host, int(port))) if port is not None else None
    if mapped_path and (Path(mapped_path).exists()):
        return {
            "allowed": True,
            "path": mapped_path,
            "reason": "Target is local/docker and source code is available in this workspace.",
        }

    if _is_local_or_private_host(host):
        return {
            "allowed": False,
            "path": None,
            "reason": "Target appears local/private, but the app source path is not mapped in this workspace.",
        }

    return {
        "allowed": False,
        "path": None,
        "reason": "Target is external and code access is not available. Only configuration-level guidance can be provided.",
    }


def _version_change_recommendations(report: dict) -> list[str]:
    open_ports = report.get("parsed", {}).get("network", {}).get("open_ports", [])
    if not isinstance(open_ports, list):
        return []

    recommendations: list[str] = []
    for item in open_ports:
        if not isinstance(item, dict):
            continue

        product = str(item.get("product") or "unknown")
        version = str(item.get("version") or "unknown")
        port = item.get("port")

        if "Apache httpd" in product and version not in {"unknown", ""}:
            recommendations.append(
                f"Port {port}: {product} {version}. Consider upgrading to a currently supported Apache 2.4.x release and re-running Nuclei for known-CVE templates."
            )
        elif "OpenSSH" in product and version not in {"unknown", ""}:
            recommendations.append(
                f"Port {port}: {product} {version}. Align with your distro security channel and apply latest OpenSSH patches to reduce exposure to protocol and auth weaknesses."
            )
        elif "Werkzeug" in product:
            recommendations.append(
                f"Port {port}: {product}. Ensure this is not an exposed development stack in production; deploy through a production WSGI server and reverse proxy."
            )

    return recommendations


def _finding_code_edit_suggestions(report: dict, code_context: dict) -> list[dict]:
    if not code_context.get("allowed"):
        return []

    findings = report.get("ai_output", {}).get("ai_output", {}).get("findings", [])
    if not isinstance(findings, list):
        return []

    code_path = str(code_context.get("path"))
    suggestions: list[dict] = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        name = str(finding.get("name", "")).lower()
        title = str(finding.get("title", "")).lower()
        template_id = str(finding.get("template_id", "")).lower()
        description = str(finding.get("description", "")).lower()
        haystack = " ".join([name, title, template_id, description])
        recommendation = str(finding.get("fix_recommendation", "")).strip()

        if "security header" in haystack or "header" in haystack:
            suggestions.append(
                {
                    "title": "Add baseline security headers in Flask responses",
                    "file": f"{code_path}/app.py",
                    "why": recommendation or "Missing headers increase risk of clickjacking, MIME sniffing, and weaker browser-side protections.",
                    "snippet": [
                        "@app.after_request",
                        "def add_security_headers(resp):",
                        "    resp.headers.setdefault('X-Frame-Options', 'DENY')",
                        "    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')",
                        "    resp.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')",
                        "    return resp",
                    ],
                }
            )
        elif "development server" in haystack or "debug" in haystack:
            suggestions.append(
                {
                    "title": "Disable debug mode and run with production server",
                    "file": f"{code_path}/app.py",
                    "why": recommendation or "Debug mode and development server exposure increases attack surface and information leakage.",
                    "snippet": [
                        "if __name__ == '__main__':",
                        "    app.run(host='0.0.0.0', port=5000, debug=False)",
                        "# Production example:",
                        "# gunicorn -w 2 -b 0.0.0.0:5000 app:app",
                    ],
                }
            )
        elif "xss" in haystack or "cross-site scripting" in haystack or "reflect" in haystack:
            suggestions.append(
                {
                    "title": "Escape reflected input before HTML rendering",
                    "file": f"{code_path}/app.py",
                    "why": recommendation or "Unsanitized reflected input can execute attacker-controlled script in browsers.",
                    "snippet": [
                        "from markupsafe import escape",
                        "",
                        "@app.get('/reflect')",
                        "def reflect():",
                        "    value = request.args.get('q', '')",
                        "    safe_value = escape(value)",
                        "    return f'<h1>Search</h1><div>{safe_value}</div>', 200",
                    ],
                }
            )
        elif "sql" in haystack or "sqli" in haystack or "injection" in haystack:
            suggestions.append(
                {
                    "title": "Use parameterized SQL queries",
                    "file": f"{code_path}/app.py",
                    "why": recommendation or "String-formatted SQL allows injection; parameterized placeholders block payload execution.",
                    "snippet": [
                        "query = 'SELECT name, role FROM users WHERE name = ?'",
                        "rows = cur.execute(query, (username,)).fetchall()",
                    ],
                }
            )

    if suggestions:
        return suggestions

    # Fallback for mapped local labs so reports still provide actionable code guidance.
    if code_path.endswith("simple_flask"):
        return [
            {
                "title": "Add baseline security headers in Flask responses",
                "file": f"{code_path}/app.py",
                "why": "Even low-risk local apps should set baseline browser protections to avoid inherited weak defaults.",
                "snippet": [
                    "@app.after_request",
                    "def add_security_headers(resp):",
                    "    resp.headers.setdefault('X-Frame-Options', 'DENY')",
                    "    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')",
                    "    resp.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')",
                    "    return resp",
                ],
            }
        ]

    if code_path.endswith("vuln_flask"):
        return [
            {
                "title": "Escape reflected input before HTML rendering",
                "file": f"{code_path}/app.py",
                "why": "The /reflect endpoint returns raw query-string content in HTML response.",
                "snippet": [
                    "from markupsafe import escape",
                    "",
                    "safe_value = escape(value)",
                    "return f'<h1>Search</h1><div>{safe_value}</div>', 200",
                ],
            },
            {
                "title": "Use parameterized SQL queries in /user",
                "file": f"{code_path}/app.py",
                "why": "The current query concatenates user input directly into SQL.",
                "snippet": [
                    "query = 'SELECT name, role FROM users WHERE name = ?'",
                    "rows = cur.execute(query, (username,)).fetchall()",
                ],
            },
            {
                "title": "Disable debug mode for non-development runs",
                "file": f"{code_path}/app.py",
                "why": "Debug mode exposes interactive traceback and internal details.",
                "snippet": [
                    "if __name__ == '__main__':",
                    "    app.run(host='0.0.0.0', port=5001, debug=False)",
                ],
            },
        ]

    return suggestions


def _build_assessment_docx(report: dict) -> bytes:
    summary = report.get("summary", {}) or {}
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    findings_summary = _docx_findings_summary(report)
    recon_summary = _docx_recon_summary(report)
    code_context = _code_access_context(report)
    version_changes = _version_change_recommendations(report)
    code_edits = _finding_code_edit_suggestions(report, code_context)

    body_parts = [
        _docx_heading("Fortexa Findings Report", 1),
        _docx_paragraph(
            "This report summarizes what is wrong, why it matters, how to fix it, how to verify fixes, and where concrete code/version changes are recommended."
        ),
        _docx_spacer(),
        _docx_heading("Overview", 2),
        _docx_paragraph(f"Target: {report.get('target', 'unknown')}"),
        _docx_paragraph(f"Run ID: {report.get('run_id', 'unknown')}"),
        _docx_paragraph(f"Run Directory: {report.get('run_dir', 'unknown')}"),
        _docx_paragraph(f"Generated At: {generated_at}"),
        _docx_paragraph(f"Open Ports: {summary.get('open_ports', 0)}"),
        _docx_paragraph(f"Vulnerabilities: {summary.get('vulnerabilities', 0)}"),
        _docx_paragraph(f"Active Risks: {summary.get('active_risks', 0)}"),
        _docx_paragraph(f"Mitigations Applied: {summary.get('mitigations_applied', 0)}"),
        _docx_paragraph(f"Simulation Scenarios: {summary.get('simulation_scenarios', 0)}"),
        _docx_spacer(),
        _docx_heading("Recon Summary", 2),
        _docx_paragraph("Observed external signals from DNS, tech fingerprinting, WAF checks, passive intel, and TLS inspection."),
        _docx_spacer(),
        _docx_heading("What Is Wrong And How To Fix It", 2),
    ]

    for line in recon_summary:
        body_parts.insert(len(body_parts) - 1, _docx_paragraph(line))

    if findings_summary:
        for index in range(0, len(findings_summary), 4):
            body_parts.append(_docx_paragraph(f"Finding {index // 4 + 1}: {findings_summary[index]}", bold=True))
            body_parts.append(_docx_paragraph(findings_summary[index + 1]))
            body_parts.append(_docx_paragraph(findings_summary[index + 2]))
            body_parts.append(_docx_paragraph(findings_summary[index + 3]))
            body_parts.append(_docx_spacer())
    else:
        body_parts.append(_docx_paragraph("No actionable findings were available in the report data."))

    body_parts.append(_docx_heading("Version Change Recommendations", 2))
    if version_changes:
        for line in version_changes:
            body_parts.append(_docx_paragraph(f"- {line}"))
    else:
        body_parts.append(_docx_paragraph("No version-specific recommendation could be inferred from discovered services."))

    body_parts.append(_docx_spacer())
    body_parts.append(_docx_heading("Code Change Suggestions", 2))
    body_parts.append(_docx_paragraph(f"Eligibility: {code_context.get('reason')}"))
    if code_edits:
        for idx, item in enumerate(code_edits, start=1):
            body_parts.append(_docx_paragraph(f"Code Suggestion {idx}: {item.get('title')}", bold=True))
            body_parts.append(_docx_paragraph(f"File: {item.get('file')}"))
            body_parts.append(_docx_paragraph(f"Why: {item.get('why')}"))
            body_parts.append(_docx_paragraph("Suggested patch snippet:"))
            for code_line in item.get("snippet", []):
                body_parts.append(_docx_code_line(str(code_line)))
            body_parts.append(_docx_spacer())
    else:
        if code_context.get("allowed"):
            body_parts.append(
                _docx_paragraph(
                    "No matched finding-specific code snippet was generated for this run. Re-run the assessment after new findings are detected."
                )
            )
        else:
            body_parts.append(
                _docx_paragraph(
                    "No direct code patch is included because this target is not confirmed as a local/docker codebase with accessible source in this workspace."
                )
            )

    body_parts.append(_docx_heading("Recommended Next Actions", 2))
    body_parts.append(_docx_paragraph("1. Apply the fixes listed above and retest the target."))
    body_parts.append(_docx_paragraph("2. Verify each remediation with the validation step in its finding block."))
    body_parts.append(_docx_paragraph("3. Re-run the assessment to confirm risk reduction and closure of previously reported issues."))

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>"
        + "".join(body_parts)
        + '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/></w:sectPr>'
        + "</w:body></w:document>"
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )

    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )

    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", rels_xml)
        archive.writestr("word/document.xml", document_xml)

    return buffer.getvalue()


def _load_assessment_report(run_id: str) -> dict | None:
    report_path = RUNS_ROOT / run_id / "assessment.json"
    if not report_path.exists():
        return None

    return json.loads(report_path.read_text(encoding="utf-8"))


def _save_assessment_docx(run_id: str, report: dict) -> Path:
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    docx_path = run_dir / "assessment.docx"
    docx_path.write_bytes(_build_assessment_docx(report))
    return docx_path


def _index_findings(report: dict) -> dict[str, dict]:
    analysis_findings = report.get("analysis", {}).get("analysis", {}).get("vulnerabilities", [])
    compliance_findings = report.get("compliance", {}).get("compliance", {}).get("findings", [])
    ai_findings = report.get("ai_output", {}).get("ai_output", {}).get("findings", [])

    indexed: dict[str, dict] = {}
    for source_name, findings in (
        ("analysis", analysis_findings),
        ("compliance", compliance_findings),
        ("ai_output", ai_findings),
    ):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            template_id = str(finding.get("template_id", "unknown"))
            indexed.setdefault(template_id, {})[source_name] = finding

    return indexed


def _verification_hint(title: str, description: str) -> str:
    lowered_title = title.lower()
    lowered_description = description.lower()

    if "development server" in lowered_title or "development server" in lowered_description:
        return "Confirm the app is served by a production WSGI server, debug mode is disabled, and only intended ports remain exposed."

    if "security header" in lowered_title or "header" in lowered_title:
        return "Re-run curl or browser devtools and confirm the missing header now appears in the response."

    return "Re-scan the target and confirm the finding no longer appears in the report."


def _docx_findings_summary(report: dict) -> list[str]:
    indexed = _index_findings(report)
    ai_findings = report.get("ai_output", {}).get("ai_output", {}).get("findings", [])

    lines: list[str] = []
    for finding in ai_findings:
        if not isinstance(finding, dict):
            continue

        template_id = str(finding.get("template_id", "unknown"))
        analysis_finding = indexed.get(template_id, {}).get("analysis", {})
        compliance_finding = indexed.get(template_id, {}).get("compliance", {})

        title = str(finding.get("name", "Unknown finding"))
        risk_level = str(finding.get("legal_risk", finding.get("severity", "LOW"))).upper()
        wrong_text = str(
            analysis_finding.get("description")
            or compliance_finding.get("legal_explanation")
            or "The assessment shows this control is missing or weak and should be hardened."
        )
        fix_text = str(finding.get("fix_recommendation", "Apply baseline hardening and retest."))
        verification = _verification_hint(title, wrong_text)

        lines.extend(
            [
                f"{title} ({risk_level})",
                f"What is wrong: {wrong_text}",
                f"How to fix: {fix_text}",
                f"How to verify: {verification}",
            ]
        )

    return lines


@app.get("/")
def dashboard():
    return render_template("dashboard.html")


@app.get("/assessment")
def assessment_page():
    return render_template("assessment.html")


@app.get("/favicon.ico")
def favicon():
    # Avoid noisy 404 entries while a real favicon is not added.
    return "", 204


@app.post("/scan")
def scan():
    payload = request.get_json(silent=True) or {}
    target = (payload.get("target") or "").strip()

    if not target:
        return jsonify({"error": "Target is required."}), 400

    with scan_control_lock:
        if runtime_state.get("scan_status") == "running":
            return jsonify({"error": "A scan is already running. Stop it first or wait."}), 409
        runtime_state["scan_status"] = "running"
        scan_cancel_event.clear()

    try:
        run_id = make_run_id(target)
        runtime_state["last_run_id"] = run_id
        runtime_state["last_run_dir"] = str(RUNS_ROOT / run_id)

        scan_result = scanner.build_scan_result(target, should_stop=scan_cancel_event.is_set)
        parsed_result = parser.build_structured_scan(scan_result)

        write_stage_artifact(run_id, "scan", scan_result)
        write_stage_artifact(run_id, "parsed", parsed_result)

        runtime_state["last_scan"] = scan_result
        runtime_state["last_parsed"] = parsed_result
        runtime_state["last_analysis"] = None
        runtime_state["last_compliance"] = None
        runtime_state["last_ai"] = None
        runtime_state["last_simulation"] = None
        runtime_state["last_defense"] = None

        return (
            jsonify(
                {
                    "stage": "scan",
                    "run_id": run_id,
                    "run_dir": str(RUNS_ROOT / run_id),
                    "scan": scan_result,
                    "parsed": parsed_result,
                    "summary": {
                        "open_ports": len(parsed_result.get("network", {}).get("open_ports", [])),
                        "vulnerabilities": len(parsed_result.get("vulnerabilities", [])),
                    },
                }
            ),
            200,
        )
    except scanner.ScanCancelled:
        return (
            jsonify(
                {
                    "stage": "scan",
                    "stopped": True,
                    "message": "Scan stopped by user.",
                }
            ),
            200,
        )
    except Exception as exc:  # noqa: BLE001 - return concise API errors
        return jsonify({"error": str(exc)}), 500
    finally:
        with scan_control_lock:
            runtime_state["scan_status"] = "idle"
            scan_cancel_event.clear()


@app.post("/scan/stop")
def stop_scan():
    with scan_control_lock:
        if runtime_state.get("scan_status") != "running":
            return jsonify({"stopped": False, "message": "No active scan to stop."}), 200

        scan_cancel_event.set()

    return jsonify({"stopped": True, "message": "Stop signal sent to running scan."}), 200


def _update_assessment_job(job_id: str, **updates) -> None:
    with assessment_lock:
        job = assessment_jobs.get(job_id)
        if not job:
            return

        job.update(updates)


def _append_assessment_log(job_id: str, message: str) -> None:
    with assessment_lock:
        job = assessment_jobs.get(job_id)
        if not job:
            return

        logs = job.setdefault("logs", [])
        logs.append(
            {
                "time": datetime.now(timezone.utc).isoformat(),
                "message": message,
            }
        )


def _run_assessment_job(job_id: str, target: str) -> None:
    with scan_control_lock:
        runtime_state["scan_status"] = "running"
        scan_cancel_event.clear()

    run_id = make_run_id(target)
    run_dir = str(RUNS_ROOT / run_id)
    _update_assessment_job(job_id, run_id=run_id, run_dir=run_dir)

    try:
        _update_assessment_job(job_id, status="running", current_step="Starting assessment")
        _append_assessment_log(job_id, "Assessment job started")

        def recon_progress(message: str) -> None:
            _update_assessment_job(job_id, current_step=message)
            _append_assessment_log(job_id, message)

        recon_result = recon.run_recon_suite(
            target,
            progress_cb=recon_progress,
        )
        write_stage_artifact(run_id, "recon", recon_result)

        _update_assessment_job(job_id, current_step="Running Nmap and Nuclei scan")
        _append_assessment_log(job_id, "Running network and vulnerability scan")
        scan_result = scanner.build_scan_result(target)
        parsed_result = parser.build_structured_scan(scan_result)
        write_stage_artifact(run_id, "scan", scan_result)
        write_stage_artifact(run_id, "parsed", parsed_result)

        _update_assessment_job(job_id, current_step="Running risk and compliance analysis")
        _append_assessment_log(job_id, "Analyzing findings with MITRE-like and compliance mapping")
        analysis_result = analyzer.build_analysis(parsed_result)
        compliance_result = compliance.build_compliance_result(analysis_result)
        write_stage_artifact(run_id, "analyzed", analysis_result)
        write_stage_artifact(run_id, "compliance", compliance_result)

        _update_assessment_job(job_id, current_step="Generating AI explanations and fixes")
        _append_assessment_log(job_id, "Generating AI recommendations")
        ai_engine.load_env_file()
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip() or None
        ai_result = ai_engine.build_ai_output(compliance_result, gemini_key, ai_engine.DEFAULT_MODEL)
        write_stage_artifact(run_id, "ai", ai_result)

        _update_assessment_job(job_id, current_step="Simulating traffic impact")
        _append_assessment_log(job_id, "Running safe traffic simulation")
        simulation_result = simulator.build_simulation(ai_result)
        write_stage_artifact(run_id, "simulation", simulation_result)

        _update_assessment_job(job_id, current_step="Applying logical mitigation plan")
        _append_assessment_log(job_id, "Running logical mitigation stage")
        defense_result = defense.build_defense(simulation_result)
        write_stage_artifact(run_id, "defense", defense_result)

        risk_counts = analysis_result.get("analysis", {}).get("summary", {}).get("risk_counts", {})
        active_risks = (
            int(risk_counts.get("HIGH", 0)) * 3
            + int(risk_counts.get("MEDIUM", 0)) * 2
            + int(risk_counts.get("LOW", 0))
        )

        report = {
            "target": target,
            "run_id": run_id,
            "run_dir": run_dir,
            "recon": recon_result,
            "scan": scan_result,
            "parsed": parsed_result,
            "analysis": analysis_result,
            "compliance": compliance_result,
            "ai_output": ai_result,
            "simulation": simulation_result,
            "defense": defense_result,
            "summary": {
                "open_ports": len(parsed_result.get("network", {}).get("open_ports", [])),
                "vulnerabilities": len(parsed_result.get("vulnerabilities", [])),
                "active_risks": active_risks,
                "simulation_scenarios": simulation_result.get("simulation", {}).get("summary", {}).get("total_scenarios", 0),
                "mitigations_applied": defense_result.get("defense", {}).get("summary", {}).get("total_items", 0),
                "risk_counts": risk_counts,
            },
        }

        write_stage_artifact(run_id, "assessment", report)

        runtime_state["last_run_id"] = run_id
        runtime_state["last_run_dir"] = run_dir
        runtime_state["last_scan"] = scan_result
        runtime_state["last_parsed"] = parsed_result
        runtime_state["last_analysis"] = analysis_result
        runtime_state["last_compliance"] = compliance_result
        runtime_state["last_ai"] = ai_result
        runtime_state["last_simulation"] = simulation_result
        runtime_state["last_defense"] = defense_result

        _append_assessment_log(job_id, "Assessment completed")
        _update_assessment_job(job_id, status="completed", current_step="Completed", report=report)
    except Exception as exc:  # noqa: BLE001
        _append_assessment_log(job_id, f"Assessment failed: {exc}")
        _update_assessment_job(job_id, status="failed", current_step="Failed", error=str(exc))
    finally:
        with scan_control_lock:
            runtime_state["scan_status"] = "idle"
            scan_cancel_event.clear()


@app.post("/assessment/start")
def assessment_start():
    payload = request.get_json(silent=True) or {}
    target = (payload.get("target") or "").strip()

    if not target:
        return jsonify({"error": "Target is required."}), 400

    with scan_control_lock:
        if runtime_state.get("scan_status") == "running":
            return jsonify({"error": "A scan or assessment is already running."}), 409

    job_id = uuid.uuid4().hex
    with assessment_lock:
        assessment_jobs[job_id] = {
            "job_id": job_id,
            "target": target,
            "status": "queued",
            "current_step": "Queued",
            "logs": [],
            "report": None,
            "error": None,
            "run_id": None,
            "run_dir": None,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    Thread(target=_run_assessment_job, args=(job_id, target), daemon=True).start()
    return jsonify({"job_id": job_id, "status": "queued"}), 202


@app.get("/assessment/status/<job_id>")
def assessment_status(job_id: str):
    with assessment_lock:
        job = assessment_jobs.get(job_id)
        if not job:
            return jsonify({"error": "Assessment job not found."}), 404

        return jsonify(job), 200


@app.get("/assessment/report/<run_id>/docx")
def assessment_report_docx(run_id: str):
    report = _load_assessment_report(run_id)
    if not report:
        return jsonify({"error": "Assessment report not found."}), 404

    docx_path = _save_assessment_docx(run_id, report)
    return send_file(
        docx_path,
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        as_attachment=True,
        download_name=f"fortexa_assessment_{run_id}.docx",
    )


@app.post("/analyze")
def analyze():
    parsed_result = runtime_state.get("last_parsed")
    if not parsed_result:
        return jsonify({"error": "No parsed scan available. Run /scan first."}), 400

    try:
        analysis_result = analyzer.build_analysis(parsed_result)
        compliance_result = compliance.build_compliance_result(analysis_result)

        # Load API key from .env and environment variables for Stage 5 generation.
        ai_engine.load_env_file()
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip() or None
        ai_result = ai_engine.build_ai_output(compliance_result, gemini_key, ai_engine.DEFAULT_MODEL)

        run_id = runtime_state.get("last_run_id") or make_run_id(parsed_result.get("target", {}).get("target_input", "target"))
        runtime_state["last_run_id"] = run_id
        runtime_state["last_run_dir"] = str(RUNS_ROOT / run_id)

        write_stage_artifact(run_id, "analyzed", analysis_result)
        write_stage_artifact(run_id, "compliance", compliance_result)
        write_stage_artifact(run_id, "ai", ai_result)

        runtime_state["last_analysis"] = analysis_result
        runtime_state["last_compliance"] = compliance_result
        runtime_state["last_ai"] = ai_result

        risk_counts = analysis_result.get("analysis", {}).get("summary", {}).get("risk_counts", {})
        active_risks = (
            int(risk_counts.get("HIGH", 0)) * 3
            + int(risk_counts.get("MEDIUM", 0)) * 2
            + int(risk_counts.get("LOW", 0))
        )

        return (
            jsonify(
                {
                    "stage": "analyze",
                    "run_id": run_id,
                    "run_dir": str(RUNS_ROOT / run_id),
                    "active_risks": active_risks,
                    "risk_count": active_risks,
                    "analysis": analysis_result,
                    "compliance": compliance_result,
                    "ai_output": ai_result,
                }
            ),
            200,
        )
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": str(exc)}), 500


@app.post("/simulate")
def simulate():
    ai_result = runtime_state.get("last_ai")
    if not ai_result:
        return jsonify({"error": "No AI output available. Run /analyze first."}), 400

    try:
        simulation_result = simulator.build_simulation(ai_result)
        run_id = runtime_state.get("last_run_id") or make_run_id(simulation_result.get("target", {}).get("target_input", "target"))
        runtime_state["last_run_id"] = run_id
        runtime_state["last_run_dir"] = str(RUNS_ROOT / run_id)

        write_stage_artifact(run_id, "simulation", simulation_result)
        runtime_state["last_simulation"] = simulation_result
        return jsonify({"stage": "simulate", "run_id": run_id, "run_dir": str(RUNS_ROOT / run_id), "simulation": simulation_result}), 200
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": str(exc)}), 500


@app.post("/defend")
def defend():
    simulation_result = runtime_state.get("last_simulation")
    if not simulation_result:
        return jsonify({"error": "No simulation output available. Run /simulate first."}), 400

    try:
        defense_result = defense.build_defense(simulation_result)
        run_id = runtime_state.get("last_run_id") or make_run_id(defense_result.get("target", {}).get("target_input", "target"))
        runtime_state["last_run_id"] = run_id
        runtime_state["last_run_dir"] = str(RUNS_ROOT / run_id)

        write_stage_artifact(run_id, "defense", defense_result)
        runtime_state["last_defense"] = defense_result
        return jsonify({"stage": "defend", "run_id": run_id, "run_dir": str(RUNS_ROOT / run_id), "defense": defense_result}), 200
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": str(exc)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
