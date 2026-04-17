#!/usr/bin/env python3
"""
Stage 1: Scanner
----------------
Runs Nmap and Nuclei safely (read-only scanning) against a target and writes
combined JSON output to data/latest_scan.json.

Usage:
    python scanner.py --target 127.0.0.1
    python scanner.py --target http://localhost:8080 --output data/scan_local.json

Important:
- Use only in controlled/lab environments.
- This script does NOT perform exploitation; it only collects scan findings.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


# Keep output under the project data folder by default.
DEFAULT_OUTPUT_FILE = Path("data/latest_scan.json")
SECURITY_HEADERS = {
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Content-Security-Policy",
    "Referrer-Policy",
}


class ScanCancelled(RuntimeError):
    """Raised when a running scan is cancelled by user request."""


CancelCheck = Optional[Callable[[], bool]]


def extract_host_from_target(target: str) -> str:
    """Extract a host/IP for Nmap from user input (URL or host/IP)."""
    if "://" in target:
        parsed = urlparse(target)
        if parsed.hostname:
            return parsed.hostname
    return target.strip()


def check_required_tools() -> None:
    """Fail fast with a beginner-friendly message if required binaries are missing."""
    missing = []
    for tool in ("nmap", "nuclei"):
        if shutil.which(tool) is None:
            missing.append(tool)

    if missing:
        missing_str = ", ".join(missing)
        raise RuntimeError(
            f"Missing required tool(s): {missing_str}. "
            "Install them and ensure they are available in PATH."
        )


def run_command_with_cancel(command: List[str], should_stop: CancelCheck = None) -> subprocess.CompletedProcess:
    """Run a subprocess while periodically checking a cancellation callback."""
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    while process.poll() is None:
        if should_stop and should_stop():
            process.terminate()
            try:
                process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
            raise ScanCancelled("Scan stopped by user.")
        time.sleep(0.2)

    stdout, stderr = process.communicate()
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def run_nmap_scan(target: str, should_stop: CancelCheck = None) -> Dict[str, Any]:
    """
    Run Nmap and parse XML output into open ports + services.

    Safe default scan:
    -sV : service/version detection
    -T3 : moderate timing profile
    -Pn : skip host discovery ping checks
    """
    host = extract_host_from_target(target)
    command = ["nmap", "-sV", "-T3", "-Pn", "-oX", "-", host]

    try:
        result = run_command_with_cancel(command, should_stop=should_stop)
    except ScanCancelled:
        raise
    except Exception as exc:
        raise RuntimeError(f"Nmap scan failed: {exc}") from exc

    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        raise RuntimeError(f"Nmap scan failed: {stderr or 'unknown nmap error'}")

    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Failed to parse Nmap XML output.") from exc

    parsed_ports: List[Dict[str, Any]] = []

    for host_node in root.findall("host"):
        ports_node = host_node.find("ports")
        if ports_node is None:
            continue

        for port_node in ports_node.findall("port"):
            state_node = port_node.find("state")
            if state_node is None or state_node.get("state") != "open":
                continue

            service_node = port_node.find("service")
            parsed_ports.append(
                {
                    "port": int(port_node.get("portid", 0)),
                    "protocol": port_node.get("protocol", "unknown"),
                    "state": state_node.get("state", "unknown"),
                    "service": (service_node.get("name") if service_node is not None else None),
                    "product": (service_node.get("product") if service_node is not None else None),
                    "version": (service_node.get("version") if service_node is not None else None),
                }
            )

    return {
        "target_input": target,
        "target_host": host,
        "open_ports": parsed_ports,
    }


def run_nuclei_scan(target: str, should_stop: CancelCheck = None) -> List[Dict[str, Any]]:
    """
    Run Nuclei and parse JSONL findings.

    -silent keeps output clean.
    -json ensures machine-readable output.
    """
    command = ["nuclei", "-u", target, "-silent", "-json"]

    try:
        result = run_command_with_cancel(command, should_stop=should_stop)
    except FileNotFoundError as exc:
        raise RuntimeError("Nuclei binary was not found.") from exc
    except ScanCancelled:
        raise

    # Nuclei may return non-zero when no templates match or config issues occur.
    # We still parse any valid JSON lines emitted on stdout.
    findings: List[Dict[str, Any]] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            # Ignore malformed lines and continue with valid ones.
            continue

        info = item.get("info", {})
        findings.append(
            {
                "template_id": item.get("template-id"),
                "name": info.get("name"),
                "severity": info.get("severity", "unknown"),
                "matched_at": item.get("matched-at"),
                "host": item.get("host"),
                "description": info.get("description"),
                "reference": info.get("reference", []),
            }
        )

    return findings


def run_passive_web_checks(target: str, should_stop: CancelCheck = None) -> List[Dict[str, Any]]:
    """Collect safe, passive HTTP findings from response headers only.

    This is intentionally non-invasive and does not submit forms, mutate state,
    or attempt any exploit behavior. It simply inspects headers on a URL target.
    """
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"}:
        return []

    if should_stop and should_stop():
        raise ScanCancelled("Scan stopped by user.")

    request = Request(target, method="HEAD")

    try:
        with urlopen(request, timeout=20) as response:
            headers = {key: value for key, value in response.headers.items()}
    except (URLError, ValueError):
        # HEAD can fail on some servers; fall back to a tiny GET.
        try:
            fallback_request = Request(target, method="GET")
            with urlopen(fallback_request, timeout=20) as response:
                headers = {key: value for key, value in response.headers.items()}
        except (URLError, ValueError):
            return []

    if should_stop and should_stop():
        raise ScanCancelled("Scan stopped by user.")

    findings: List[Dict[str, Any]] = []
    server_header = (headers.get("Server") or "").lower()

    if any(name in server_header for name in ("werkzeug", "flask", "development server")):
        findings.append(
            {
                "template_id": "passive-development-server-exposed",
                "name": "Development server exposed",
                "severity": "medium",
                "matched_at": target,
                "host": target,
                "description": (
                    "The HTTP response indicates a development server or debug-oriented "
                    "stack is exposed. In a lab this is expected, but in real deployments "
                    "it should be replaced with a production WSGI server."
                ),
                "reference": ["OWASP deployment guidance"],
                "source": "passive-check",
            }
        )

    for header_name in sorted(SECURITY_HEADERS):
        if header_name not in headers:
            findings.append(
                {
                    "template_id": f"passive-missing-{header_name.lower().replace('-', '_')}",
                    "name": f"Missing security header: {header_name}",
                    "severity": "low",
                    "matched_at": target,
                    "host": target,
                    "description": (
                        f"The {header_name} header is not present in the HTTP response. "
                        "This weakens baseline browser-side hardening."
                    ),
                    "reference": ["OWASP Secure Headers Project"],
                    "source": "passive-check",
                }
            )

    if "x-powered-by" in {key.lower() for key in headers}:
        findings.append(
            {
                "template_id": "passive-x-powered-by-exposed",
                "name": "Technology disclosure via X-Powered-By",
                "severity": "low",
                "matched_at": target,
                "host": target,
                "description": (
                    "The X-Powered-By header discloses implementation details that are "
                    "not usually needed for clients."
                ),
                "reference": ["OWASP Information Exposure"],
                "source": "passive-check",
            }
        )

    return findings


def build_scan_result(target: str, should_stop: CancelCheck = None) -> Dict[str, Any]:
    """Run both scanners and return a single JSON-friendly object."""
    if should_stop and should_stop():
        raise ScanCancelled("Scan stopped by user.")

    nmap_data = run_nmap_scan(target, should_stop=should_stop)
    nuclei_data = run_nuclei_scan(target, should_stop=should_stop)
    passive_findings = run_passive_web_checks(target, should_stop=should_stop)
    combined_findings = nuclei_data + passive_findings

    return {
        "stage": "scanner",
        "scanned_at_utc": datetime.utcnow().isoformat() + "Z",
        "target": target,
        "nmap": nmap_data,
        "nuclei": {
            "total_findings": len(combined_findings),
            "vulnerabilities": combined_findings,
        },
    }


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    """Save JSON output with pretty formatting for easy reading."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 1 scanner: run Nmap + Nuclei and output combined JSON."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target URL/IP/hostname (examples: 127.0.0.1, localhost, http://localhost:8080)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_FILE),
        help="Output JSON file path (default: data/latest_scan.json)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    output_file = Path(args.output)

    try:
        check_required_tools()
        result = build_scan_result(args.target)
        save_json(result, output_file)
    except Exception as exc:  # noqa: BLE001 - keep CLI errors simple for beginners
        print(f"[ERROR] {exc}")
        return 1

    print("[OK] Scan completed successfully.")
    print(f"[OK] Output saved to: {output_file}")
    print(
        f"[OK] Open ports found: {len(result.get('nmap', {}).get('open_ports', []))}, "
        f"Nuclei findings: {result.get('nuclei', {}).get('total_findings', 0)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
