#!/usr/bin/env python3
"""
Stage 5: AI Engine
------------------
Generates simple explanations and fix recommendations from compliance findings.

Primary mode:
- Gemini API (if API key is provided)

Fallback mode:
- Rule-based explanation + recommendation validation

Input:
- Stage 4 compliance JSON

Output:
- AI-enriched JSON containing explanation and fix recommendation per finding
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib import error, request

DEFAULT_OUTPUT_FILE = Path("data/ai_scan.json")
DEFAULT_MODEL = "gemini-1.5-flash"


def load_env_file(env_path: Path = Path(".env")) -> None:
    """Load KEY=VALUE pairs from .env if environment variables are not already set."""
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")

        if key and key not in os.environ:
            os.environ[key] = value


def load_json(file_path: Path) -> Dict[str, Any]:
    """Load compliance JSON and validate top-level type."""
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in file: {file_path}") from exc

    if not isinstance(data, dict):
        raise ValueError("Input JSON must be an object at the top level.")

    return data


def default_fix_for_risk(legal_risk: str) -> str:
    """Return a safe default recommendation for each legal risk band."""
    risk = legal_risk.upper()
    if risk == "HIGH":
        return (
            "Immediately restrict exposure, rotate credentials, apply security patches, "
            "and start incident response documentation."
        )
    if risk == "MEDIUM":
        return (
            "Apply targeted patches, tighten access controls, and increase monitoring "
            "for this affected component."
        )
    return "Keep baseline controls updated and continue periodic security validation."


def rule_based_generation(finding: Dict[str, Any]) -> Tuple[str, str]:
    """Generate deterministic explanation and recommendation without external AI."""
    name = finding.get("name", "Unknown finding")
    legal_risk = str(finding.get("legal_risk", "LOW")).upper()
    technique = finding.get("attack_technique", "Discovery")

    explanation = (
        f"{name} is associated with {technique}. Based on current compliance mapping, "
        f"the legal risk is {legal_risk}. This indicates that data protection controls "
        "should be reviewed for this exposure."
    )
    recommendation = default_fix_for_risk(legal_risk)
    return explanation, recommendation


def sanitize_model_text(text: str, fallback: str) -> str:
    """Clean model output and ensure non-empty fallback-safe text."""
    cleaned = (text or "").strip()
    if not cleaned:
        return fallback
    return cleaned.replace("\n", " ").strip()


def validate_recommendation(recommendation: str, legal_risk: str) -> str:
    """Rule-based validation to keep AI suggestions actionable and safe."""
    rec = (recommendation or "").strip()
    if len(rec) < 20:
        return default_fix_for_risk(legal_risk)

    banned_terms = ["exploit", "attack", "payload", "malware", "bypass"]
    lowered = rec.lower()
    if any(term in lowered for term in banned_terms):
        return default_fix_for_risk(legal_risk)

    return rec


def call_gemini(api_key: str, model: str, prompt: str) -> str:
    """Call Gemini generateContent API and return plain response text."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "topP": 0.9,
            "maxOutputTokens": 220,
        },
    }

    req = request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with request.urlopen(req, timeout=25) as response:
            raw = response.read().decode("utf-8")
    except error.URLError as exc:
        raise RuntimeError(f"Gemini API request failed: {exc}") from exc

    try:
        data = json.loads(raw)
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Gemini API response format was unexpected.") from exc


def ai_generate_for_finding(
    finding: Dict[str, Any],
    api_key: str | None,
    model: str,
) -> Dict[str, Any]:
    """Generate explanation + recommendation using Gemini or fallback rules."""
    fallback_expl, fallback_rec = rule_based_generation(finding)

    if not api_key:
        return {
            "explanation": fallback_expl,
            "fix_recommendation": fallback_rec,
            "source": "rule-based",
        }

    name = finding.get("name", "Unknown finding")
    legal_risk = finding.get("legal_risk", "LOW")
    technique = finding.get("attack_technique", "Discovery")

    explanation_prompt = (
        "You are a security assistant. Write one short beginner-friendly explanation "
        "for this finding in 1-2 sentences. "
        f"Finding: {name}. Technique: {technique}. Legal risk: {legal_risk}. "
        "Focus on defensive understanding only."
    )

    recommendation_prompt = (
        "You are a defensive security assistant. Provide one concise remediation "
        "recommendation in 1-2 sentences. "
        f"Finding: {name}. Legal risk: {legal_risk}. "
        "Do not include offensive or exploit instructions."
    )

    try:
        ai_expl = call_gemini(api_key, model, explanation_prompt)
        ai_rec = call_gemini(api_key, model, recommendation_prompt)

        explanation = sanitize_model_text(ai_expl, fallback_expl)
        recommendation = sanitize_model_text(ai_rec, fallback_rec)
        recommendation = validate_recommendation(recommendation, str(legal_risk))

        return {
            "explanation": explanation,
            "fix_recommendation": recommendation,
            "source": "gemini",
        }
    except Exception:
        return {
            "explanation": fallback_expl,
            "fix_recommendation": fallback_rec,
            "source": "rule-based",
        }


def build_ai_output(compliance_data: Dict[str, Any], api_key: str | None, model: str) -> Dict[str, Any]:
    """Create Stage 5 output by enriching compliance findings with AI guidance."""
    findings = compliance_data.get("compliance", {}).get("findings", [])

    enriched_findings: List[Dict[str, Any]] = []
    source_counts = {"gemini": 0, "rule-based": 0}

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        ai_part = ai_generate_for_finding(finding, api_key, model)
        source = ai_part["source"]
        source_counts[source] = source_counts.get(source, 0) + 1

        enriched_findings.append(
            {
                "template_id": finding.get("template_id", "unknown"),
                "name": finding.get("name", "unknown"),
                "legal_risk": finding.get("legal_risk", "LOW"),
                "attack_technique": finding.get("attack_technique", "Discovery"),
                "explanation": ai_part["explanation"],
                "fix_recommendation": ai_part["fix_recommendation"],
                "generation_source": source,
            }
        )

    return {
        "stage": "ai_engine",
        "source_stage": compliance_data.get("stage", "compliance"),
        "target": compliance_data.get("target", {}),
        "ai_output": {
            "findings": enriched_findings,
            "summary": {
                "total_items": len(enriched_findings),
                "generation_sources": source_counts,
            },
        },
    }


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    """Write AI output JSON to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 5 AI engine: generate explanation and fix recommendation."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to compliance JSON file (example: data/compliance_scan_dvwa.json)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_FILE),
        help="Path for AI output JSON (default: data/ai_scan.json)",
    )
    parser.add_argument(
        "--api-key",
        default="",
        help="Gemini API key (optional, can also use GEMINI_API_KEY env var or .env)",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Gemini model name (default: {DEFAULT_MODEL})",
    )
    return parser.parse_args()


def main() -> int:
    load_env_file()
    args = parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)

    api_key = (args.api_key or os.getenv("GEMINI_API_KEY", "")).strip() or None

    try:
        compliance_data = load_json(input_path)
        ai_result = build_ai_output(compliance_data, api_key, args.model)
        save_json(ai_result, output_path)
    except Exception as exc:  # noqa: BLE001 - concise CLI error for beginners
        print(f"[ERROR] {exc}")
        return 1

    summary = ai_result["ai_output"]["summary"]
    print("[OK] AI generation completed successfully.")
    print(f"[OK] Input file: {input_path}")
    print(f"[OK] Output file: {output_path}")
    print(
        "[OK] Summary: "
        f"total={summary['total_items']}, "
        f"gemini={summary['generation_sources']['gemini']}, "
        f"rule_based={summary['generation_sources']['rule-based']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
