#!/usr/bin/env python3
"""
Stage 6: Simulator
------------------
Safely simulates attack scenarios from Stage 5 AI output.

Important:
- This module does NOT perform real network attacks.
- It only generates logical/synthetic simulation metrics.

Input:
- Stage 5 AI output JSON

Output:
- Simulation JSON with scenario details, synthetic impact metrics,
  and safety notes.

Usage:
    python simulator.py --input data/ai_scan_simple_flask.json
    python simulator.py --input data/ai_scan_simple_flask.json --output data/simulation_scan_simple_flask.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_OUTPUT_FILE = Path("data/simulation_scan.json")


def load_json(file_path: Path) -> Dict[str, Any]:
    """Load AI output JSON and validate top-level type."""
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in file: {file_path}") from exc

    if not isinstance(data, dict):
        raise ValueError("Input JSON must be an object at the top level.")

    return data


def risk_weight(legal_risk: str) -> int:
    """Map legal risk level to a simple numeric weight."""
    level = (legal_risk or "LOW").upper()
    if level == "HIGH":
        return 3
    if level == "MEDIUM":
        return 2
    return 1


def simulate_for_finding(item: Dict[str, Any]) -> Dict[str, Any]:
    """Create a synthetic impact simulation for one finding."""
    legal_risk = item.get("legal_risk", "LOW")
    weight = risk_weight(str(legal_risk))

    # Synthetic, deterministic simulation metrics only.
    baseline_req_per_min = 120
    simulated_spike = baseline_req_per_min + (weight * 70)
    estimated_error_rate = round(1.5 * weight, 1)
    estimated_response_delay_ms = 120 + (weight * 90)

    return {
        "template_id": item.get("template_id", "unknown"),
        "name": item.get("name", "unknown"),
        "legal_risk": str(legal_risk).upper(),
        "scenario": "Safe traffic spike simulation (logical)",
        "simulated_metrics": {
            "baseline_requests_per_min": baseline_req_per_min,
            "simulated_requests_per_min": simulated_spike,
            "estimated_error_rate_percent": estimated_error_rate,
            "estimated_response_delay_ms": estimated_response_delay_ms,
        },
        "note": "No real traffic was generated. Values are synthetic for safety.",
    }


def build_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build summary stats for simulation output."""
    highest_spike = 0
    avg_delay = 0.0

    if results:
        spikes = [r["simulated_metrics"]["simulated_requests_per_min"] for r in results]
        delays = [r["simulated_metrics"]["estimated_response_delay_ms"] for r in results]
        highest_spike = max(spikes)
        avg_delay = round(sum(delays) / len(delays), 2)

    return {
        "total_scenarios": len(results),
        "highest_simulated_requests_per_min": highest_spike,
        "average_estimated_response_delay_ms": avg_delay,
    }


def build_simulation(ai_data: Dict[str, Any]) -> Dict[str, Any]:
    """Build Stage 6 simulation output from Stage 5 AI output."""
    findings = ai_data.get("ai_output", {}).get("findings", [])

    scenarios: List[Dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        scenarios.append(simulate_for_finding(item))

    return {
        "stage": "simulator",
        "source_stage": ai_data.get("stage", "ai_engine"),
        "target": ai_data.get("target", {}),
        "simulation": {
            "safety_mode": "enabled",
            "results": scenarios,
            "summary": build_summary(scenarios),
        },
    }


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    """Write simulation output JSON to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 6 simulator: safe logical attack scenario simulation."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to AI output JSON (example: data/ai_scan_simple_flask.json)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_FILE),
        help="Path for simulation output JSON (default: data/simulation_scan.json)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)

    try:
        ai_data = load_json(input_path)
        simulation_output = build_simulation(ai_data)
        save_json(simulation_output, output_path)
    except Exception as exc:  # noqa: BLE001 - concise beginner-friendly error output
        print(f"[ERROR] {exc}")
        return 1

    summary = simulation_output["simulation"]["summary"]
    print("[OK] Simulation completed safely.")
    print(f"[OK] Input file: {input_path}")
    print(f"[OK] Output file: {output_path}")
    print(
        "[OK] Summary: "
        f"scenarios={summary['total_scenarios']}, "
        f"peak_rpm={summary['highest_simulated_requests_per_min']}, "
        f"avg_delay_ms={summary['average_estimated_response_delay_ms']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
