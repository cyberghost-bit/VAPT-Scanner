#!/usr/bin/env python3
"""
Advanced VAPT Scanner — Python 3 Entry Point & Full CLI Security Scanner.

Usage:
    python3 app.py                               Launch the web application (http://localhost:3000)
    python3 app.py --check                       Verify runtime prerequisites and syntax checks
    python3 app.py --scan <url>                  Run the full Python OWASP Top 10 (2025) audit
    python3 app.py --scan <url> --type quick     Run a faster defensive scan (full|recon|vuln|quick)
    python3 app.py --scan <url> --json out.json  Save full scan output as JSON
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.scanner import VAPTScanner
from modules.security import validate_target_url


def load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from .env without overriding existing environment variables."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ.setdefault(key, value)


def get_node_major_version() -> int | None:
    """Return the installed Node.js major version, or None if unavailable."""
    node_bin = shutil.which("node")
    if not node_bin:
        return None
    try:
        out = subprocess.check_output([node_bin, "-v"], text=True, timeout=5).strip()
        match = re.match(r"^v(\d+)", out)
        return int(match.group(1)) if match else None
    except (subprocess.SubprocessError, OSError, ValueError):
        return None


def ensure_node_runtime(auto_install: bool = True) -> bool:
    """Verify Node.js 22+ is available and install npm dependencies if missing."""
    major = get_node_major_version()
    if major is None:
        print("[ERROR] Node.js is required to serve the web UI & PDF reports (install Node.js 22+).", file=sys.stderr)
        return False
    if major < 22:
        print(f"[ERROR] Node.js 22+ is required (detected v{major}).", file=sys.stderr)
        return False

    node_modules = ROOT_DIR / "node_modules"
    if not node_modules.exists():
        if not auto_install:
            print("[WARN] node_modules/ is missing. Run 'npm install' or launch via 'python3 app.py'.")
            return False
        npm_bin = shutil.which("npm")
        if not npm_bin:
            print("[ERROR] npm is not available in PATH. Cannot install web dependencies.", file=sys.stderr)
            return False
        print("[INFO] First-time setup: installing web UI & PDF reporting dependencies...")
        result = subprocess.run([npm_bin, "install"], cwd=str(ROOT_DIR))
        if result.returncode != 0:
            print("[ERROR] npm install failed.", file=sys.stderr)
            return False
    return True


def run_checks() -> int:
    """Run local environment and syntax verification checks for Python and Node.js modules."""
    print(f"Python version : {sys.version.split()[0]}")
    major = get_node_major_version()
    print(f"Node.js version: v{major}" if major is not None else "Node.js version: MISSING")
    print(f"node_modules   : {'present' if (ROOT_DIR / 'node_modules').exists() else 'missing (auto-installed on launch)'}")

    for py_rel in ("app.py", "modules/__init__.py", "modules/security.py", "modules/scanner.py"):
        py_path = ROOT_DIR / py_rel
        res = subprocess.run([sys.executable, "-m", "py_compile", str(py_path)], capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[FAIL] Python syntax check failed for {py_rel}:\n{res.stderr}", file=sys.stderr)
            return 1
        print(f"[OK]   Python valid : {py_rel}")

    if major is None or major < 22:
        return 1

    node_bin = shutil.which("node")
    for js_rel in ("server.js", "lib/database.js", "lib/scanner.js", "lib/reportGenerator.js"):
        js_path = ROOT_DIR / js_rel
        res = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[FAIL] JS syntax check failed for {js_rel}:\n{res.stderr}", file=sys.stderr)
            return 1
        print(f"[OK]   JS valid     : {js_rel}")

    print("[OK]   Environment check passed.")
    return 0


def launch_server(port_override: int | None = None) -> int:
    """Launch the web application (Express UI + Python scanning engine backend)."""
    if not ensure_node_runtime(auto_install=True):
        return 1

    env = os.environ.copy()
    env.setdefault("PYTHON_BIN", sys.executable)
    if port_override is not None:
        env["PORT"] = str(port_override)
    port = env.get("PORT", "3000")

    node_bin = shutil.which("node")
    server_script = ROOT_DIR / "server.js"
    if not server_script.is_file():
        print("[ERROR] server.js not found.", file=sys.stderr)
        return 1

    print("=" * 64)
    print("  Advanced VAPT Scanner")
    print(f"  Python {sys.version.split()[0]} Scanner Engine  |  Web UI: http://localhost:{port}")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)

    proc = subprocess.Popen([node_bin, str(server_script)], cwd=str(ROOT_DIR), env=env)

    def _forward_signal(signum: int, _frame: Any) -> None:
        if proc.poll() is None:
            proc.send_signal(signum)

    signal.signal(signal.SIGINT, _forward_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _forward_signal)

    try:
        return proc.wait()
    except KeyboardInterrupt:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        return 0


def run_cli_scan(raw_url: str, scan_type: str = "full", json_out: str | None = None, wordlist: str = "") -> int:
    """Run the full 4-phase defensive Python VAPTScanner engine from the terminal."""
    try:
        target_info = validate_target_url(raw_url)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    scanner = VAPTScanner(target_info["normalized_target"], scan_type=scan_type, wordlist=wordlist)

    def emit(message: str, phase: str) -> None:
        print(f"[{phase.upper():8s}] {message}")

    results = scanner.run_full_assessment(emit=emit)
    analysis = results.get("analysis") or {}
    vulns = analysis.get("vulnerabilities") or []
    counts = analysis.get("severity_counts") or {}

    if json_out:
        out_path = Path(json_out).resolve()
        out_path.write_text(json.dumps({"target": target_info["normalized_target"], "results": results}, indent=2), encoding="utf-8")
        print(f"\n[OK] Wrote full JSON report to {out_path}")

    print("\n" + "=" * 64)
    print(f"  Target       : {target_info['normalized_target']}")
    print(f"  Overall Risk : {analysis.get('overall_risk', 'Low')} (Score: {analysis.get('risk_score', 0)})")
    print(
        f"  Findings     : Critical={counts.get('Critical', 0)}, "
        f"High={counts.get('High', 0)}, Medium={counts.get('Medium', 0)}, Low={counts.get('Low', 0)}"
    )
    print("=" * 64)
    for idx, v in enumerate(vulns[:25], start=1):
        meta = " | ".join(p for p in (v.get("owasp"), v.get("cwe"), v.get("confidence")) if p)
        print(f"  {idx:2d}. [{v.get('severity', 'Info')}] {v.get('type', 'Finding')} ({meta})")
        if v.get("url"):
            print(f"      URL: {v['url']}")
    if len(vulns) > 25:
        print(f"  ... and {len(vulns) - 25} more finding(s) (use --json to export full list).")
    return 0


def main() -> int:
    load_dotenv(ROOT_DIR / ".env")
    parser = argparse.ArgumentParser(
        description="Advanced VAPT Scanner — Python 3 launcher & full OWASP Top 10 (2025) scanner CLI."
    )
    parser.add_argument("--port", type=int, default=None, help="Override server port (default: PORT env or 3000)")
    parser.add_argument("--check", action="store_true", help="Verify Python & Node.js runtime and syntax checks")
    parser.add_argument("--scan", metavar="URL", help="Run the full Python VAPT scan against an authorized URL")
    parser.add_argument("--type", dest="scan_type", default="full", choices=("full", "recon", "vuln", "quick"), help="Scan profile for --scan")
    parser.add_argument("--wordlist", default="", help="Optional comma-separated extra paths for directory discovery")
    parser.add_argument("--json", metavar="FILE", help="Save --scan output to a JSON file")
    args = parser.parse_args()

    if args.check:
        return run_checks()
    if args.scan:
        return run_cli_scan(args.scan, scan_type=args.scan_type, json_out=args.json, wordlist=args.wordlist)
    return launch_server(port_override=args.port)


if __name__ == "__main__":
    raise SystemExit(main())
