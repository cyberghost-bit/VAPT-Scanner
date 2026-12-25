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
import atexit
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    import fcntl
except ImportError:  # Windows fallback
    fcntl = None  # type: ignore[assignment]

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


def _find_node_bin() -> tuple[str | None, int | None]:
    """Return (node_path, major_version) checking PATH first, then local .nodeenv."""
    candidates = [shutil.which("node")]
    for rel in (".nodeenv/bin/node", ".nodeenv/Scripts/node.exe"):
        local_node = ROOT_DIR / rel
        if local_node.is_file():
            candidates.append(str(local_node))

    for node_bin in candidates:
        if not node_bin:
            continue
        try:
            out = subprocess.check_output([node_bin, "-v"], text=True, timeout=5).strip()
            match = re.match(r"^v(\d+)", out)
            major = int(match.group(1)) if match else None
            if major is not None and major >= 22:
                return node_bin, major
        except (subprocess.SubprocessError, OSError, ValueError):
            continue
    return None, None


def _find_npm_bin(node_bin: str) -> str | None:
    """Locate the npm executable paired with node_bin or on PATH."""
    node_dir = Path(node_bin).resolve().parent
    for name in ("npm", "npm.cmd"):
        sibling = node_dir / name
        if sibling.is_file():
            return str(sibling)
    return shutil.which("npm")


def _bootstrap_local_node() -> str | None:
    """Install a local Node.js 22 runtime via nodeenv if system Node 22+ is absent."""
    env_dir = ROOT_DIR / ".nodeenv"
    if not env_dir.exists():
        print("[INFO] Node.js 22+ not found; bootstrapping local Node.js runtime via nodeenv...", flush=True)
        res = subprocess.run(
            [sys.executable, "-m", "nodeenv", "--node=22.14.0", "--prebuilt", str(env_dir)],
            cwd=str(ROOT_DIR),
        )
        if res.returncode != 0:
            return None
    node_bin, _ = _find_node_bin()
    return node_bin


def get_node_major_version() -> int | None:
    """Return the installed Node.js major version, or None if unavailable."""
    _, major = _find_node_bin()
    if major is not None:
        return major
    node_bin = shutil.which("node")
    if not node_bin:
        return None
    try:
        out = subprocess.check_output([node_bin, "-v"], text=True, timeout=5).strip()
        match = re.match(r"^v(\d+)", out)
        return int(match.group(1)) if match else None
    except (subprocess.SubprocessError, OSError, ValueError):
        return None


def _resolve_node_bin(auto_install: bool = True) -> str | None:
    """Return a Node.js 22+ binary path, bootstrapping via nodeenv if allowed and missing."""
    node_bin, _ = _find_node_bin()
    if node_bin:
        return node_bin
    if auto_install:
        try:
            import nodeenv  # noqa: F401
        except ImportError:
            nodeenv = None
        if nodeenv is not None:
            return _bootstrap_local_node()
    return None


def ensure_node_runtime(auto_install: bool = True) -> bool:
    """Verify Node.js 22+ is available and install npm dependencies if missing."""
    node_bin = _resolve_node_bin(auto_install=auto_install)
    if not node_bin:
        major = get_node_major_version()
        if major is None:
            print("[ERROR] Node.js is required to serve the web UI & PDF reports (install Node.js 22+).", file=sys.stderr)
        else:
            print(f"[ERROR] Node.js 22+ is required (detected v{major}).", file=sys.stderr)
        return False

    node_modules = ROOT_DIR / "node_modules"
    if not node_modules.exists():
        if not auto_install:
            print("[WARN] node_modules/ is missing. Run 'npm install' or launch via 'python3 app.py'.")
            return False
        npm_bin = _find_npm_bin(node_bin)
        if not npm_bin:
            print("[ERROR] npm is not available in PATH. Cannot install web dependencies.", file=sys.stderr)
            return False
        env = os.environ.copy()
        node_dir = str(Path(node_bin).resolve().parent)
        env["PATH"] = node_dir + os.pathsep + env.get("PATH", "")
        print("[INFO] First-time setup: installing web UI & PDF reporting dependencies...", flush=True)
        result = subprocess.run([npm_bin, "install", "--omit=dev"], cwd=str(ROOT_DIR), env=env)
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


# ─── WSGI Gateway (supports `gunicorn app:app --bind 0.0.0.0:$PORT`) ──────────

_HOP_BY_HOP = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})
_MAX_PROXY_BODY_BYTES = 2 * 1024 * 1024
_backend_lock = threading.Lock()
_backend_proc: subprocess.Popen[bytes] | None = None
_backend_port: int | None = None


def _get_internal_port() -> int:
    raw = os.environ.get("INTERNAL_NODE_PORT", "").strip()
    if raw.isdigit():
        return int(raw)
    public_port = int(os.environ.get("PORT", "3000")) if os.environ.get("PORT", "").isdigit() else 3000
    candidate = 3099
    if candidate == public_port:
        candidate = 3100
    return candidate


def _backend_healthy(port: int, timeout: float = 0.5) -> bool:
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        body = resp.read(256)
        return resp.status == 200 and b'"status"' in body
    except OSError:
        return False
    finally:
        if conn is not None:
            conn.close()


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _stop_owned_backend() -> None:
    global _backend_proc
    proc = _backend_proc
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    _backend_proc = None


atexit.register(_stop_owned_backend)


def _ensure_backend_ready() -> int:
    """Start (or attach to) the loopback Express backend and return its port."""
    global _backend_proc, _backend_port

    if _backend_port is not None and _backend_healthy(_backend_port):
        return _backend_port

    with _backend_lock:
        load_dotenv(ROOT_DIR / ".env")
        target_port = _get_internal_port()
        if _backend_healthy(target_port):
            _backend_port = target_port
            return target_port

        lock_path = ROOT_DIR / ".vapt-backend.lock"
        lock_file = None
        try:
            if fcntl is not None:
                lock_file = open(lock_path, "a+", encoding="utf-8")
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)

            if _backend_healthy(target_port):
                _backend_port = target_port
                return target_port

            if not ensure_node_runtime(auto_install=True):
                raise RuntimeError("Node.js 22+ runtime or npm dependencies could not be initialized.")

            node_bin = _resolve_node_bin(auto_install=False)
            if not node_bin:
                raise RuntimeError("Node.js 22+ binary unavailable.")

            if _port_in_use(target_port) and not _backend_healthy(target_port):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp:
                    tmp.bind(("127.0.0.1", 0))
                    target_port = tmp.getsockname()[1]

            env = os.environ.copy()
            env["HOST"] = "127.0.0.1"
            env["PORT"] = str(target_port)
            env.setdefault("PYTHON_BIN", sys.executable)
            node_dir = str(Path(node_bin).resolve().parent)
            env["PATH"] = node_dir + os.pathsep + env.get("PATH", "")

            server_script = ROOT_DIR / "server.js"
            if not server_script.is_file():
                raise RuntimeError("server.js not found.")

            _backend_proc = subprocess.Popen(
                [node_bin, str(server_script)],
                cwd=str(ROOT_DIR),
                env=env,
            )

            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                if _backend_proc.poll() is not None:
                    raise RuntimeError(f"Backend server exited with code {_backend_proc.returncode}.")
                if _backend_healthy(target_port):
                    _backend_port = target_port
                    return target_port
                time.sleep(0.15)
            raise RuntimeError("Backend server timed out before becoming healthy.")
        finally:
            if lock_file is not None:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                finally:
                    lock_file.close()


def _read_request_body(environ: dict[str, Any]) -> bytes | None:
    length_raw = environ.get("CONTENT_LENGTH") or ""
    stream = environ.get("wsgi.input")
    if stream is None:
        return None
    if length_raw.isdigit():
        length = int(length_raw)
        if length <= 0:
            return None
        if length > _MAX_PROXY_BODY_BYTES:
            raise ValueError("Request body too large.")
        return stream.read(length)
    return None


def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
    """WSGI entry point that proxies traffic to the internal Express server on loopback."""
    try:
        port = _ensure_backend_ready()
    except Exception as exc:
        print(f"[WSGI Error] {exc}", file=sys.stderr, flush=True)
        payload = b"Service temporarily unavailable."
        start_response("503 Service Unavailable", [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Content-Length", str(len(payload))),
        ])
        return [payload]

    try:
        body = _read_request_body(environ)
    except ValueError:
        payload = b"Payload too large."
        start_response("413 Payload Too Large", [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Content-Length", str(len(payload))),
        ])
        return [payload]

    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/") or "/"
    query = environ.get("QUERY_STRING", "")
    target = f"{path}?{query}" if query else path

    headers: dict[str, str] = {}
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            header_name = key[5:].replace("_", "-").title()
            if header_name.lower() in _HOP_BY_HOP or header_name.lower() == "host":
                continue
            headers[header_name] = str(value)

    content_type = environ.get("CONTENT_TYPE")
    if content_type:
        headers["Content-Type"] = content_type
    if body is not None:
        headers["Content-Length"] = str(len(body))

    incoming_host = environ.get("HTTP_HOST") or environ.get("SERVER_NAME", "")
    if incoming_host:
        headers["Host"] = incoming_host
        headers.setdefault("X-Forwarded-Host", incoming_host.split(",")[0].strip())

    existing_proto = environ.get("HTTP_X_FORWARDED_PROTO", "").split(",")[0].strip()
    headers["X-Forwarded-Proto"] = existing_proto or environ.get("wsgi.url_scheme", "http")

    remote_addr = environ.get("REMOTE_ADDR", "")
    if remote_addr:
        prior_xff = headers.get("X-Forwarded-For", "").strip()
        headers["X-Forwarded-For"] = f"{prior_xff}, {remote_addr}" if prior_xff else remote_addr

    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=130)
        conn.request(method, target, body=body, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers: list[tuple[str, str]] = []
        for h_name, h_val in resp.getheaders():
            if h_name.lower() in _HOP_BY_HOP or h_name.lower() == "content-length":
                continue
            resp_headers.append((h_name, h_val))
        resp_headers.append(("Content-Length", str(len(resp_body))))
        status_line = f"{resp.status} {resp.reason}"
        start_response(status_line, resp_headers)
        return [resp_body]
    except OSError as exc:
        print(f"[WSGI Proxy Error] {exc}", file=sys.stderr, flush=True)
        payload = b"Bad gateway."
        start_response("502 Bad Gateway", [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Content-Length", str(len(payload))),
        ])
        return [payload]
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
