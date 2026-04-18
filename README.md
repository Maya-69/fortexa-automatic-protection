# CNS Setup

This project provides a single setup script for Linux and Windows:

```bash
python setup.py
```

## What the setup script does

- Installs core system tools (best effort by OS package manager):
  - `nmap`
  - DNS tools (`dig` via distro package)
  - `whatweb`
  - `wafw00f`
  - `git`
- Installs Python requirements from `requirements.txt`
- Installs `wafw00f` Python package
- Installs `theHarvester` from source into `tools/theHarvester` and creates a launcher in `tools/bin`

## Optional flags

```bash
python setup.py --python-only
python setup.py --skip-system
```

## Notes

- Docker is **not** installed by this script. Install Docker manually if you want container-based testing.
- If you want to run theHarvester manually from terminal, add `tools/bin` to your `PATH`.
- The application recon stage can still detect tools from common local paths even if they are not globally installed.

## Local Vulnerable Test Targets

- `test_targets/simple_flask` on `http://127.0.0.1:5000`
- `test_targets/vuln_flask` on `http://127.0.0.1:5001` (intentionally insecure for lab testing)

Start lab targets with Docker:

```bash
docker compose up --build -d simple-flask vuln-flask
```

When scanning localhost/docker targets whose code is present in this workspace, DOCX reports include concrete code-change snippets and version-change recommendations. For external targets, reports only provide non-code guidance.
