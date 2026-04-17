#!/usr/bin/env python3
"""
Stage 7: Defense
----------------
Simulates mitigation strategies on top of Stage 6 simulation output.

Important:
- This module does NOT apply real firewall/network changes.
- It performs logical mitigation simulation only.

Mitigations simulated:
- Rate limiting
- IP blocking (logical)

Input:
- Stage 6 simulation JSON

Output:
- Defense JSON with mitigation actions and estimated post-defense metrics

Usage:
    python defense.py --input data/simulation_scan_simple_flask.json
    python defense.py --input data/simulation_scan_simple_flask.json --output data/defense_scan_simple_flask.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_OUTPUT_FILE = Path("data/defense_scan.json")


def load_json(file_path: Path) -> Dict[str, Any]:
    """Load simulation JSON and validate top-level object."""
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in file: {file_path}") from exc

    if not isinstance(data, dict):
        raise ValueError("Input JSON must be an object at the top level.")

    return data


def mitigation_profile(legal_risk: str) -> Dict[str, Any]:
    """Return logical mitigation intensity based on legal risk."""
    level = str(legal_risk or "LOW").upper()

    if level == "HIGH":
        return {
            "rate_limit_rpm": 140,
            "block_score_threshold": 75,
            "request_reduction_factor": 0.45,
            "delay_reduction_factor": 0.60,
        }
    if level == "MEDIUM":
        return {
            "rate_limit_rpm": 180,
            "block_score_threshold": 85,
            "request_reduction_factor": 0.30,
            "delay_reduction_factor": 0.40,
        }

    return {
        "rate_limit_rpm": 240,
        "block_score_threshold": 92,
        "request_reduction_factor": 0.18,
        "delay_reduction_factor": 0.25,
    }


def apply_defense(result: Dict[str, Any]) -> Dict[str, Any]:
    """Logically apply mitigation to a single simulation result."""
    metrics = result.get("simulated_metrics", {})
    legal_risk = result.get("legal_risk", "LOW")
    profile = mitigation_profile(str(legal_risk))

    simulated_rpm = int(metrics.get("simulated_requests_per_min", 0))
    simulated_delay = int(metrics.get("estimated_response_delay_ms", 0))
    simulated_error_rate = float(metrics.get("estimated_error_rate_percent", 0.0))

    reduced_rpm = int(simulated_rpm * (1.0 - profile["request_reduction_factor"]))
    reduced_delay = int(simulated_delay * (1.0 - profile["delay_reduction_factor"]))
    reduced_error_rate = round(max(simulated_error_rate - 0.8, 0.0), 2)

    return {
        "template_id": result.get("template_id", "unknown"),
        "name": result.get("name", "unknown"),
        "legal_risk": str(legal_risk).upper(),
        "mitigations": {
            "rate_limiting": {
                "enabled": True,
                "limit_requests_per_min": profile["rate_limit_rpm"],
            },
            "ip_blocking": {
                "enabled": True,
                "block_score_threshold": profile["block_score_threshold"],
            },
        },
        "before": {
            "simulated_requests_per_min": simulated_rpm,
            "estimated_response_delay_ms": simulated_delay,
            "estimated_error_rate_percent": simulated_error_rate,
        },
        "after": {
            "estimated_requests_per_min": reduced_rpm,
            "estimated_response_delay_ms": reduced_delay,
            "estimated_error_rate_percent": reduced_error_rate,
        },
        "note": "Mitigation effects are simulated logically; no real blocking or throttling was applied.",
    }


def build_summary(actions: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build summary stats for defense simulation."""
    total = len(actions)
    rate_limit_enabled = sum(1 for a in actions if a.get("mitigations", {}).get("rate_limiting", {}).get("enabled"))
    ip_block_enabled = sum(1 for a in actions if a.get("mitigations", {}).get("ip_blocking", {}).get("enabled"))

    avg_before_rpm = 0.0
    avg_after_rpm = 0.0

    if total:
        before_vals = [a["before"]["simulated_requests_per_min"] for a in actions]
        after_vals = [a["after"]["estimated_requests_per_min"] for a in actions]
        avg_before_rpm = round(sum(before_vals) / total, 2)
        avg_after_rpm = round(sum(after_vals) / total, 2)

    return {
        "total_items": total,
        "rate_limiting_enabled_count": rate_limit_enabled,
        "ip_blocking_enabled_count": ip_block_enabled,
        "average_requests_per_min_before": avg_before_rpm,
        "average_requests_per_min_after": avg_after_rpm,
    }


def build_defense(simulation_data: Dict[str, Any]) -> Dict[str, Any]:
    """Create Stage 7 defense output from Stage 6 simulation input."""
    results = simulation_data.get("simulation", {}).get("results", [])

    actions: List[Dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        actions.append(apply_defense(item))

    return {
        "stage": "defense",
        "source_stage": simulation_data.get("stage", "simulator"),
        "target": simulation_data.get("target", {}),
        "defense": {
            "mode": "logical_simulation",
            "actions": actions,
            "summary": build_summary(actions),
        },
    }


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    """Write defense output JSON to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 7 defense: simulate mitigation via rate limiting and IP blocking."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to simulation JSON (example: data/simulation_scan_simple_flask.json)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_FILE),
        help="Path for defense output JSON (default: data/defense_scan.json)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)

    try:
        simulation_data = load_json(input_path)
        defense_output = build_defense(simulation_data)
        save_json(defense_output, output_path)
    except Exception as exc:  # noqa: BLE001 - concise beginner-friendly errors
        print(f"[ERROR] {exc}")
        return 1

    summary = defense_output["defense"]["summary"]
    print("[OK] Defense simulation completed successfully.")
    print(f"[OK] Input file: {input_path}")
    print(f"[OK] Output file: {output_path}")
    print(
        "[OK] Summary: "
        f"items={summary['total_items']}, "
        f"rate_limit={summary['rate_limiting_enabled_count']}, "
        f"ip_block={summary['ip_blocking_enabled_count']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
