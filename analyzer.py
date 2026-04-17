#!/usr/bin/env python3
"""
Stage 3: Analyzer
-----------------
Maps parsed vulnerabilities to attack techniques and assigns risk levels.

Input:
- Structured JSON from parser.py

Output:
- Analysis JSON with:
  - vulnerability -> attack technique mapping
  - risk level per vulnerability (LOW, MEDIUM, HIGH)
  - summary counts for risk levels and techniques

Usage:
    python analyzer.py --input data/parsed_scan_dvwa.json
    python analyzer.py --input data/parsed_scan_dvwa.json --output data/analyzed_scan_dvwa.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_OUTPUT_FILE = Path("data/analyzed_scan.json")

# Simple keyword mapping from vulnerability text to high-level attack techniques.
TECHNIQUE_KEYWORDS = {
    "Initial Access": ["login", "auth", "credential", "default", "exposed", "admin"],
    "Execution": ["rce", "command", "code execution", "template injection"],
    "Persistence": ["backdoor", "startup", "scheduled", "autostart"],
    "Privilege Escalation": ["privilege", "sudo", "root", "escalation"],
    "Defense Evasion": ["bypass", "obfuscation", "evasion"],
    "Credential Access": ["password", "token", "secret", "apikey", "api key"],
    "Discovery": ["directory listing", "info leak", "version", "enumeration"],
    "Lateral Movement": ["smb", "ssh", "rdp", "pivot"],
    "Collection": ["dump", "extract", "data exposure"],
    "Exfiltration": ["exfiltration", "data leak", "download sensitive"],
    "Impact": ["dos", "ddos", "destruction", "overwrite", "wipe"],
}


def load_json(file_path: Path) -> Dict[str, Any]:
    """Load parsed JSON and validate top-level type."""
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in file: {file_path}") from exc

    if not isinstance(data, dict):
        raise ValueError("Input JSON must be an object at the top level.")

    return data


def severity_to_risk(severity: str) -> str:
    """Convert severity string into Stage 3 risk levels."""
    sev = (severity or "unknown").lower()
    if sev in {"critical", "high"}:
        return "HIGH"
    if sev == "medium":
        return "MEDIUM"
    return "LOW"


def detect_technique(vulnerability: Dict[str, Any]) -> str:
    """Map a vulnerability to a broad attack technique using keywords."""
    haystack = " ".join(
        [
            str(vulnerability.get("name", "")),
            str(vulnerability.get("description", "")),
            str(vulnerability.get("template_id", "")),
        ]
    ).lower()

    for technique, keywords in TECHNIQUE_KEYWORDS.items():
        for keyword in keywords:
            if keyword in haystack:
                return technique

    # Safe fallback when no keyword matches.
    return "Discovery"


def analyze_vulnerabilities(vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Analyze each vulnerability and attach technique + risk level."""
    analyzed: List[Dict[str, Any]] = []

    for vuln in vulnerabilities:
        if not isinstance(vuln, dict):
            continue

        severity = str(vuln.get("severity", "unknown")).lower()
        analyzed.append(
            {
                "template_id": vuln.get("template_id", "unknown"),
                "name": vuln.get("name", "unknown"),
                "severity": severity,
                "risk_level": severity_to_risk(severity),
                "attack_technique": detect_technique(vuln),
                "host": vuln.get("host", "unknown"),
                "matched_at": vuln.get("matched_at", "unknown"),
                "description": vuln.get("description", "No description provided."),
            }
        )

    return analyzed


def build_summary(analyzed_vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build Stage 3 summary counts for dashboard and logs."""
    risk_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    technique_counts: Dict[str, int] = {}

    for vuln in analyzed_vulnerabilities:
        risk = vuln.get("risk_level", "LOW")
        risk_counts[risk] = risk_counts.get(risk, 0) + 1

        technique = vuln.get("attack_technique", "Discovery")
        technique_counts[technique] = technique_counts.get(technique, 0) + 1

    return {
        "total_vulnerabilities": len(analyzed_vulnerabilities),
        "risk_counts": risk_counts,
        "technique_counts": technique_counts,
    }


def build_analysis(parsed_scan: Dict[str, Any]) -> Dict[str, Any]:
    """Create Stage 3 analyzer output from Stage 2 parsed input."""
    vulnerabilities = parsed_scan.get("vulnerabilities", [])
    analyzed_vulnerabilities = analyze_vulnerabilities(vulnerabilities)

    return {
        "stage": "analyzer",
        "source_stage": parsed_scan.get("stage", "parser"),
        "target": parsed_scan.get("target", {}),
        "analysis": {
            "vulnerabilities": analyzed_vulnerabilities,
            "summary": build_summary(analyzed_vulnerabilities),
        },
    }


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    """Write analysis JSON to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 3 analyzer: map vulnerabilities to techniques and risk levels."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to parsed JSON file (example: data/parsed_scan_dvwa.json)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_FILE),
        help="Path for analysis output JSON (default: data/analyzed_scan.json)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)

    try:
        parsed_scan = load_json(input_path)
        analysis_result = build_analysis(parsed_scan)
        save_json(analysis_result, output_path)
    except Exception as exc:  # noqa: BLE001 - keep CLI output beginner-friendly
        print(f"[ERROR] {exc}")
        return 1

    summary = analysis_result["analysis"]["summary"]
    print("[OK] Analysis completed successfully.")
    print(f"[OK] Input file: {input_path}")
    print(f"[OK] Output file: {output_path}")
    print(
        "[OK] Summary: "
        f"total={summary['total_vulnerabilities']}, "
        f"LOW={summary['risk_counts']['LOW']}, "
        f"MEDIUM={summary['risk_counts']['MEDIUM']}, "
        f"HIGH={summary['risk_counts']['HIGH']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
