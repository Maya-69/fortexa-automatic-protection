#!/usr/bin/env python3
"""Recon helpers for the assessment page.

All checks are read-only and intended for controlled lab environments.
"""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse


ProgressCallback = Optional[Callable[[str], None]]


def _resolve_tool_binary(tool: str) -> str | None:
    found = shutil.which(tool)
    if found:
        return found

    candidates = [
        Path.cwd() / "tools" / "bin" / tool,
        Path.cwd() / "tools" / "bin" / f"{tool}.cmd",
        Path.home() / ".local" / "bin" / tool,
        Path.home() / ".local" / "bin" / f"{tool}.cmd",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)

    return None


def _run_command(command: list[str], timeout: int = 40) -> Dict[str, Any]:
    tool = command[0]
    resolved_tool = _resolve_tool_binary(tool)
    if resolved_tool is None:
        return {
            "tool": tool,
            "available": False,
            "success": False,
            "stdout": "",
            "stderr": f"{tool} not found in PATH",
            "exit_code": None,
        }

    executable_command = [resolved_tool, *command[1:]]

    try:
        result = subprocess.run(
            executable_command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "tool": tool,
            "available": True,
            "success": result.returncode == 0,
            "stdout": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
            "exit_code": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {
            "tool": tool,
            "available": True,
            "success": False,
            "stdout": "",
            "stderr": f"Timed out after {timeout}s",
            "exit_code": -1,
        }
    except KeyboardInterrupt:
        return {
            "tool": tool,
            "available": True,
            "success": False,
            "stdout": "",
            "stderr": "Command interrupted",
            "exit_code": -2,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "tool": tool,
            "available": True,
            "success": False,
            "stdout": "",
            "stderr": f"Command error: {exc}",
            "exit_code": -3,
        }


def _run_theharvester(host: str) -> Dict[str, Any]:
    base_limit = int(os.getenv("CNS_HARVESTER_LIMIT", "50"))
    primary_timeout = int(os.getenv("CNS_HARVESTER_TIMEOUT", "150"))
    primary_source = os.getenv("CNS_HARVESTER_SOURCE", "all")

    primary = _run_command(
        ["theHarvester", "-d", host, "-b", primary_source, "-l", str(base_limit)],
        timeout=primary_timeout,
    )

    primary_timed_out = primary.get("exit_code") == -1
    if primary.get("success") or not primary_timed_out:
        return primary

    # If the full source sweep times out, retry quickly with a lightweight source.
    fallback_limit = max(10, min(base_limit, 25))
    fallback_timeout = min(primary_timeout, 75)
    fallback_source = os.getenv("CNS_HARVESTER_FALLBACK_SOURCE", "crtsh")
    fallback = _run_command(
        ["theHarvester", "-d", host, "-b", fallback_source, "-l", str(fallback_limit)],
        timeout=fallback_timeout,
    )
    fallback["primary_timeout"] = primary.get("stderr")
    fallback["fallback_used"] = True

    if fallback.get("success"):
        fallback_output = fallback.get("stdout") or ""
        fallback["stdout"] = (
            "Primary source set timed out; fallback source succeeded.\n" + fallback_output
        ).strip()
        return fallback

    fallback_error = fallback.get("stderr") or "unknown error"
    fallback["stderr"] = (
        f"Primary source set timed out ({primary.get('stderr')}); "
        f"fallback source failed ({fallback_error})"
    )
    return fallback


def _extract_host_and_url(target: str) -> tuple[str, str]:
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.hostname or target
        return host, target
    host = target.split("/")[0].strip()
    return host, f"http://{host}"


def _tls_info(host: str, port: int = 443) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "host": host,
        "port": port,
        "success": False,
        "tls_version": None,
        "cipher": None,
        "certificate_subject": None,
        "certificate_issuer": None,
        "error": None,
    }

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                cert = secure_sock.getpeercert() or {}
                subject = cert.get("subject", [])
                issuer = cert.get("issuer", [])
                cipher = secure_sock.cipher()

                info["success"] = True
                info["tls_version"] = secure_sock.version()
                info["cipher"] = cipher[0] if cipher else None
                info["certificate_subject"] = str(subject)
                info["certificate_issuer"] = str(issuer)
    except Exception as exc:  # noqa: BLE001
        info["error"] = str(exc)

    return info


def run_recon_suite(target: str, progress_cb: ProgressCallback = None) -> Dict[str, Any]:
    host, normalized_url = _extract_host_and_url(target)

    if progress_cb:
        progress_cb("Resolving host with nslookup")
    nslookup = _run_command(["nslookup", host], timeout=20)

    if progress_cb:
        progress_cb("Resolving DNS records with dig")
    dig = _run_command(["dig", "+short", host], timeout=20)

    if progress_cb:
        progress_cb("Fingerprinting technologies with whatweb")
    whatweb = _run_command(["whatweb", normalized_url], timeout=45)

    if progress_cb:
        progress_cb("Detecting WAF signatures with wafw00f")
    wafw00f = _run_command(["wafw00f", normalized_url], timeout=45)

    if progress_cb:
        progress_cb("Collecting passive intel with theHarvester")
    the_harvester = _run_theharvester(host)

    if progress_cb:
        progress_cb("Inspecting TLS and certificate details")
    tls = _tls_info(host, 443)

    return {
        "target": target,
        "host": host,
        "normalized_url": normalized_url,
        "tools": {
            "nslookup": nslookup,
            "dig": dig,
            "whatweb": whatweb,
            "wafw00f": wafw00f,
            "theHarvester": the_harvester,
        },
        "tls": tls,
    }
