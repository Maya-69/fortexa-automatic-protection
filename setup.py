#!/usr/bin/env python3
"""Cross-platform project setup script.

This script bootstraps system tools and Python dependencies
Docker is intentionally not installed here.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
TOOLS_DIR = REPO_ROOT / "tools"
TOOLS_BIN = TOOLS_DIR / "bin"
THE_HARVESTER_DIR = TOOLS_DIR / "theHarvester"


def run(cmd: list[str], *, check: bool = True) -> int:
    print(f"[RUN] {' '.join(cmd)}")
    completed = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    if check and completed.returncode != 0:
        raise RuntimeError(f"Command failed ({completed.returncode}): {' '.join(cmd)}")
    return completed.returncode


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def install_python_requirements() -> None:
    print("\n[STEP] Installing Python requirements")
    run([sys.executable, "-m", "pip", "install", "--upgrade", "pip"], check=False)
    run([sys.executable, "-m", "pip", "install", "-r", str(REPO_ROOT / "requirements.txt")])


def _linux_install_with_package_manager() -> None:
    if command_exists("apt-get"):
        run(["sudo", "apt-get", "update"])
        run(
            [
                "sudo",
                "apt-get",
                "install",
                "-y",
                "nmap",
                "dnsutils",
                "whatweb",
                "wafw00f",
                "git",
                "python3-venv",
            ]
        )
        return

    if command_exists("dnf"):
        run(["sudo", "dnf", "install", "-y", "nmap", "bind-utils", "whatweb", "wafw00f", "git", "python3-pip"])
        return

    if command_exists("pacman"):
        run(["sudo", "pacman", "-Sy", "--noconfirm", "nmap", "bind", "whatweb", "wafw00f", "git", "python-pip"])
        return

    if command_exists("zypper"):
        run(["sudo", "zypper", "--non-interactive", "install", "nmap", "bind-utils", "whatweb", "wafw00f", "git", "python3-pip"])
        return

    print("[WARN] No supported Linux package manager found. Install nmap/dig/whatweb/wafw00f manually.")


def _windows_install_with_winget() -> None:
    if not command_exists("winget"):
        print("[WARN] winget not found. Install Nmap/Git manually on Windows.")
        return

    run(["winget", "install", "-e", "--id", "Insecure.Nmap"], check=False)
    run(["winget", "install", "-e", "--id", "Git.Git"], check=False)

    # whatweb depends on Ruby (gem-based install)
    run(["winget", "install", "-e", "--id", "RubyInstallerTeam.Ruby.3.2"], check=False)


def install_wafw00f_python() -> None:
    print("\n[STEP] Ensuring wafw00f Python package")
    run([sys.executable, "-m", "pip", "install", "--upgrade", "wafw00f"], check=False)


def install_theharvester_from_source() -> None:
    print("\n[STEP] Installing theHarvester from source")
    ensure_dir(TOOLS_DIR)
    ensure_dir(TOOLS_BIN)

    if not THE_HARVESTER_DIR.exists():
        run(["git", "clone", "https://github.com/laramies/theHarvester.git", str(THE_HARVESTER_DIR)])
    else:
        print("[INFO] theHarvester repo already exists, pulling latest changes")
        run(["git", "-C", str(THE_HARVESTER_DIR), "pull"], check=False)

    venv_dir = THE_HARVESTER_DIR / ".venv"
    if not venv_dir.exists():
        run([sys.executable, "-m", "venv", str(venv_dir)])

    venv_python = venv_dir / ("Scripts/python.exe" if platform.system() == "Windows" else "bin/python")
    run([str(venv_python), "-m", "pip", "install", "--upgrade", "pip"], check=False)

    # theHarvester moved from requirements/base.txt to pyproject.toml.
    # Support both layouts to keep setup working across repo versions.
    pyproject_file = THE_HARVESTER_DIR / "pyproject.toml"
    legacy_requirements = THE_HARVESTER_DIR / "requirements/base.txt"
    if pyproject_file.exists():
        run([str(venv_python), "-m", "pip", "install", str(THE_HARVESTER_DIR)])
    elif legacy_requirements.exists():
        run([str(venv_python), "-m", "pip", "install", "-r", str(legacy_requirements)])
    else:
        raise RuntimeError(
            f"Could not find dependency manifest in {THE_HARVESTER_DIR} "
            "(expected pyproject.toml or requirements/base.txt)"
        )

    if platform.system() == "Windows":
        venv_harvester_exe = venv_dir / "Scripts/theHarvester.exe"
    else:
        venv_harvester_exe = venv_dir / "bin/theHarvester"

    if venv_harvester_exe.exists():
        launch_cmd = f'"{venv_harvester_exe}" "$@"'
        if platform.system() == "Windows":
            launch_cmd = f'"{venv_harvester_exe}" %*'
    else:
        # Fallback to module invocation if the console script isn't generated.
        launch_cmd = f'"{venv_python}" -m theHarvester "$@"'
        if platform.system() == "Windows":
            launch_cmd = f'"{venv_python}" -m theHarvester %*'

    if platform.system() == "Windows":
        launcher = TOOLS_BIN / "theHarvester.cmd"
        launcher.write_text(
            "@echo off\r\n"
            f"{launch_cmd}\r\n",
            encoding="utf-8",
        )
    else:
        launcher = TOOLS_BIN / "theHarvester"
        launcher.write_text(
            "#!/usr/bin/env bash\n"
            f"{launch_cmd}\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)

    print(f"[OK] theHarvester launcher created at: {launcher}")


def print_post_setup_notes() -> None:
    print("\n[DONE] Setup complete")
    print(f"- Project tools wrapper directory: {TOOLS_BIN}")
    print("- If needed, add the wrapper directory to PATH for manual CLI usage.")
    print("- Docker is intentionally NOT installed by this script.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bootstrap CNS dependencies on Linux or Windows")
    parser.add_argument("--python-only", action="store_true", help="Only install Python dependencies")
    parser.add_argument("--skip-system", action="store_true", help="Skip OS package-manager installs")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    os_name = platform.system()
    print(f"[INFO] Operating system: {os_name}")

    try:
        if not args.python_only and not args.skip_system:
            if os_name == "Linux":
                _linux_install_with_package_manager()
            elif os_name == "Windows":
                _windows_install_with_winget()
            else:
                print("[WARN] Unsupported OS for automatic system package installation.")

        install_python_requirements()
        install_wafw00f_python()
        install_theharvester_from_source()
        print_post_setup_notes()
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
