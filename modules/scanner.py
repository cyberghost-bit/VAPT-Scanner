#!/usr/bin/env python3
"""
Advanced VAPT Scanner — Pure Python 3 Defensive Scanning Engine (OWASP Top 10 2025).

Can be imported directly from app.py or invoked as a streaming JSONL worker by server.js:
    python3 modules/scanner.py --target https://example.com --scan-type full
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import gzip
import html
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import deque
from typing import Any, Callable

# Support both package import (`from modules.scanner import VAPTScanner`)
# and direct script execution (`python3 modules/scanner.py ...`).
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.security import is_private_or_reserved_ip, mask_secret, validate_target_url

MAX_BODY_BYTES = 262_144  # 256 KB inspection window
USER_AGENT = "Advanced-VAPT-Scanner/3.0 (Authorized Defensive Security Assessment)"


def _decode_body(raw: bytes, content_encoding: str) -> str:
    enc = (content_encoding or "").lower()
    data = raw
    try:
        if "gzip" in enc:
            data = gzip.decompress(raw)
        elif "deflate" in enc:
            try:
                data = zlib.decompress(raw)
            except zlib.error:
                data = zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:
        data = raw
    return data[:MAX_BODY_BYTES].decode("utf-8", errors="ignore")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class HTTPClient:
    """Lightweight HTTP/HTTPS client with cookie jar, decompression, and same-host redirect control."""

    def __init__(self, timeout: float = 5.5, allowed_host: str = "") -> None:
        self.timeout = timeout
        self.allowed_host = allowed_host.lower()
        self.cookie_jar = http.cookiejar.CookieJar()
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=self.ssl_ctx),
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
        )

    def _single_request(
        self,
        target_url: str,
        method: str = "GET",
        data: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        req_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        if extra_headers:
            req_headers.update(extra_headers)
        req = urllib.request.Request(target_url, data=data, headers=req_headers, method=method)
        req_timeout = timeout if timeout is not None else self.timeout
        try:
            with self._opener.open(req, timeout=req_timeout) as resp:
                raw = resp.read(MAX_BODY_BYTES)
                hdrs = self._headers_dict(resp.headers)
                body = _decode_body(raw, str(hdrs.get("content-encoding", "")))
                return {
                    "status": resp.status,
                    "headers": hdrs,
                    "body": body,
                    "url": target_url,
                    "ok": 200 <= resp.status < 400,
                }
        except urllib.error.HTTPError as err:
            raw = err.read(MAX_BODY_BYTES) if err.fp else b""
            hdrs = self._headers_dict(err.headers) if err.headers else {}
            body = _decode_body(raw, str(hdrs.get("content-encoding", "")))
            return {
                "status": err.code,
                "headers": hdrs,
                "body": body,
                "url": target_url,
                "ok": False,
            }
        except Exception as exc:
            return {
                "status": 0,
                "headers": {},
                "body": "",
                "url": target_url,
                "ok": False,
                "error": str(exc),
            }

    @staticmethod
    def _headers_dict(msg: Any) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if not msg:
            return out
        for key in set(k.lower() for k in msg.keys()):
            vals = msg.get_all(key) or []
            if key == "set-cookie":
                out[key] = vals
            elif len(vals) == 1:
                out[key] = vals[0]
            else:
                out[key] = ", ".join(vals)
        return out

    def request(
        self,
        target_url: str,
        method: str = "GET",
        data: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float | None = None,
        follow_redirects: bool = False,
        max_hops: int = 4,
    ) -> dict[str, Any]:
        current = target_url
        chain: list[dict[str, Any]] = []
        hops = 0
        while True:
            resp = self._single_request(current, method=method, data=data, extra_headers=extra_headers, timeout=timeout)
            if not follow_redirects or resp["status"] not in (301, 302, 303, 307, 308) or hops >= max_hops:
                if chain:
                    resp["redirect_chain"] = chain
                return resp
            loc = resp["headers"].get("location", "")
            if not loc:
                if chain:
                    resp["redirect_chain"] = chain
                return resp
            next_url = urllib.parse.urljoin(current, str(loc))
            chain.append({"status": resp["status"], "location": next_url})
            next_host = (urllib.parse.urlparse(next_url).hostname or "").lower()
            if self.allowed_host and next_host != self.allowed_host:
                resp["redirect_chain"] = chain
                return resp
            current = next_url
            hops += 1


COMMON_DIRS = [
    "admin", "administrator", "login", "wp-admin", "wp-login.php",
    "api", "v1", "v2", "backup", "backup.zip", "backup.tar.gz", "db.sql", "dump.sql",
    "config", "config.php", "config.json", "wp-config.php.bak", "web.config",
    "docker-compose.yml", "Dockerfile", ".DS_Store",
    "test", "dev", "staging", "static", "assets", "dashboard", "console",
    ".git/HEAD", ".git/config", ".env", ".env.local", ".env.production", ".env.bak", ".env.old",
    ".htaccess", ".htpasswd", "robots.txt", "sitemap.xml",
    "security.txt", ".well-known/security.txt", ".well-known/change-password",
    "server-status", "server-info", "phpinfo.php", "info.php",
    "README.md", "package.json", "composer.json",
    "error.log", "debug.log", "logs/error.log", "crossdomain.xml",
]

API_PATTERNS = [
    "/api/", "/api/v1/", "/api/v2/", "/rest/", "/graphql",
    "/swagger", "/swagger.json", "/swagger-ui.html", "/api-docs",
    "/openapi.json", "/v3/api-docs", "/api/health", "/api/status",
    "/api/config", "/api/users", "/actuator", "/actuator/env",
    "/actuator/health", "/actuator/beans", "/wp-json/wp/v2/users",
    "/.well-known/openid-configuration",
]

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445,
    3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
]

PORT_SERVICES = {
    21: ("FTP", "High"),
    22: ("SSH", "Medium"),
    23: ("Telnet", "High"),
    25: ("SMTP", "Low"),
    53: ("DNS", "Low"),
    80: ("HTTP", "Low"),
    110: ("POP3", "Medium"),
    139: ("NetBIOS", "Medium"),
    143: ("IMAP", "Medium"),
    443: ("HTTPS", "Low"),
    445: ("SMB", "High"),
    3000: ("HTTP-Dev", "Medium"),
    3306: ("MySQL", "High"),
    3389: ("RDP", "High"),
    5000: ("HTTP-App", "Medium"),
    5432: ("PostgreSQL", "High"),
    5900: ("VNC", "High"),
    6379: ("Redis", "Critical"),
    8000: ("HTTP-Alt", "Low"),
    8080: ("HTTP-Proxy", "Low"),
    8443: ("HTTPS-Alt", "Low"),
    9200: ("Elasticsearch", "Critical"),
    27017: ("MongoDB", "Critical"),
}

SQL_ERROR_SIGNATURES = [
    ("MySQL", re.compile(r"you have an error in your sql syntax|warning:\s*mysql|mysqli_fetch|mysql_fetch_array|sqlstate\[42000\]", re.I)),
    ("PostgreSQL", re.compile(r"pg_query\(\)|postgresql.*error|unterminated quoted string at or near|psqlexception", re.I)),
    ("MSSQL", re.compile(r"unclosed quotation mark after the character string|microsoft sql native client|odbc sql server driver|sqlserverexception", re.I)),
    ("Oracle", re.compile(r"ora-\d{5}|oracle error|quoted string not properly terminated", re.I)),
    ("SQLite", re.compile(r"sqlite_exception|sqlite3::operationalerror|near \".*\": syntax error|unrecognized token", re.I)),
    ("PDO/Generic", re.compile(r"pdoexception|sqlstate\[[0-9a-z]{5}\]|syntax error in query expression", re.I)),
    ("MongoDB", re.compile(r"mongoerror|cast to objectid failed", re.I)),
]


def _parse_semver(ver: str) -> tuple[int, int, int]:
    nums = [int(p) for p in re.findall(r"\d+", ver)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def _finding(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "confidence": "High",
        "cwe": None,
        "owasp": None,
        **data,
    }


def _strip_tags_len(body: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<script[\s\S]*?</script>", " ", body, flags=re.I)).strip()


class VAPTScanner:
    """Enterprise defensive, non-destructive VAPT scanner implemented in pure Python 3."""

    def __init__(self, target_url: str, scan_type: str = "full", wordlist: str = "") -> None:
        raw = target_url if "://" in target_url else f"https://{target_url}"
        parsed = urllib.parse.urlparse(raw)
        self.target = raw
        self.parsed = parsed
        self.hostname = (parsed.hostname or "").lower()
        default_port = 443 if parsed.scheme == "https" else 80
        port = parsed.port or default_port
        host_header = self.hostname if port == default_port else f"{self.hostname}:{port}"
        self.base_url = f"{parsed.scheme}://{host_header}"
        self.port = port
        self.scan_type = scan_type if scan_type in ("full", "recon", "vuln", "quick") else "full"
        self.wordlist = str(wordlist or "")
        self.http = HTTPClient(timeout=3.5 if self.scan_type == "quick" else 5.5, allowed_host=self.hostname)

        self._home_cache: dict[str, Any] | None = None
        self._soft404_cache: dict[str, Any] | None = None
        self._crawled_urls: list[str] = []
        self._crawled_forms: list[dict[str, Any]] = []
        self._crawled_params: dict[str, list[str]] = {}

    def _req(self, url: str, **opts: Any) -> dict[str, Any]:
        return self.http.request(url, **opts)

    def _get_home_response(self) -> dict[str, Any]:
        if self._home_cache is None:
            self._home_cache = self._req(self.base_url, follow_redirects=True, timeout=6.0)
        return self._home_cache

    def _get_soft404_baseline(self) -> dict[str, Any]:
        if self._soft404_cache is not None:
            return self._soft404_cache
        canary = f"vapt-not-found-{secrets.token_hex(6)}"
        resp = self._req(f"{self.base_url}/{canary}", timeout=3.5)
        body = resp.get("body") or ""
        ct = str(resp.get("headers", {}).get("content-type", "")).lower()
        self._soft404_cache = {
            "status": resp.get("status", 0),
            "length": len(body),
            "is_html": "text/html" in ct or bool(re.search(r"<!doctype html|<html\b", body, re.I)),
            "title": (re.search(r"<title[^>]*>([^<]{0,120})</title>", body, re.I) or [None, ""])[1].strip().lower(),
            "sample": _strip_tags_len(body)[:240],
        }
        return self._soft404_cache

    def _is_soft404_match(self, resp: dict[str, Any], baseline: dict[str, Any]) -> bool:
        if not baseline or baseline["status"] not in (200, 301, 302):
            return False
        if resp.get("status") != baseline["status"]:
            return False
        body = resp.get("body") or ""
        blen = baseline["length"]
        if blen == 0 and len(body) == 0:
            return True
        if blen > 0 and abs(len(body) - blen) / max(1, blen) < 0.08:
            return True
        title_m = re.search(r"<title[^>]*>([^<]{0,120})</title>", body, re.I)
        title = title_m.group(1).strip().lower() if title_m else ""
        if baseline["is_html"] and title and title == baseline["title"]:
            return True
        return False

    @staticmethod
    def _verify_sensitive_content(path: str, resp: dict[str, Any]) -> tuple[bool, str]:
        p = path.lower().lstrip("/")
        body = resp.get("body") or ""
        ct = str(resp.get("headers", {}).get("content-type", "")).lower()
        is_html = "text/html" in ct or bool(re.search(r"<!doctype html|<html\b", body, re.I))

        if p.startswith(".env") or p.endswith(".bak") or p.endswith(".old"):
            if not is_html and re.search(r"(^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+|DB_PASSWORD|DB_HOST|<\?php)", body, re.M):
                return True, f"Confirmed sensitive configuration/backup file ({p}) exposed"
            return False, ""
        if p == "web.config":
            if not is_html and "<configuration" in body.lower():
                return True, "Confirmed IIS web.config configuration exposed"
            return False, ""
        if p == "docker-compose.yml":
            if not is_html and re.search(r"^\s*services\s*:", body, re.M):
                return True, "Confirmed docker-compose.yml deployment file exposed"
            return False, ""
        if p == "dockerfile":
            if not is_html and re.search(r"^FROM\s+\S+", body, re.M):
                return True, "Confirmed Dockerfile build definition exposed"
            return False, ""
        if p == ".ds_store":
            if not is_html and ("Bud1" in body[:16] or "application/octet-stream" in ct):
                return True, "Confirmed macOS .DS_Store metadata file exposed"
            return False, ""
        if p == ".git/head":
            if re.match(r"^ref:\s*refs/", body.strip()) or re.fullmatch(r"[0-9a-f]{40}", body.strip(), re.I):
                return True, "Confirmed Git repository HEAD exposed"
            return False, ""
        if p == ".git/config":
            if "[core]" in body and "repositoryformatversion" in body:
                return True, "Confirmed Git repository config exposed"
            return False, ""
        if "phpinfo" in p or p == "info.php":
            if "phpinfo()" in body.lower() and "php version" in body.lower():
                return True, "Confirmed phpinfo() diagnostic page exposed"
            return False, ""
        if p in ("server-status", "server-info"):
            if "apache server status" in body.lower() or "apache server information" in body.lower():
                return True, f"Confirmed Apache {p} diagnostic page exposed"
            return False, ""
        if p in ("package.json", "composer.json"):
            if not is_html and ('"dependencies"' in body or '"require"' in body) and body.strip().startswith("{"):
                return True, f"Confirmed {p} manifest disclosed"
            return False, ""
        if p.endswith(".sql"):
            if not is_html and re.search(r"(create table|insert into|mysqldump|postgresql database dump)", body, re.I):
                return True, "Confirmed SQL database dump exposed"
            return False, ""
        if p.endswith(".log"):
            if not is_html and len(body.strip()) > 20 and re.search(r"(error|exception|warn|trace|\[20\d\d|\d{4}-\d{2}-\d{2})", body, re.I):
                return True, "Confirmed application log file exposed"
            return False, ""
        if p.endswith(".zip") or p.endswith(".tar.gz"):
            if any(t in ct for t in ("zip", "gzip", "octet-stream")) or body.startswith("PK") or body.startswith("\x1f\x8b"):
                return True, "Confirmed archive backup downloadable"
            return False, ""
        if p == ".htpasswd":
            if not is_html and re.search(r"^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13})", body, re.M):
                return True, "Confirmed .htpasswd credentials file exposed"
            return False, ""
        return False, ""

    def _base_domain(self) -> str:
        if not self.hostname:
            return ""
        try:
            ipaddress.ip_address(self.hostname)
            return ""
        except ValueError:
            pass
        parts = self.hostname.split(".")
        if len(parts) < 2:
            return ""
        return ".".join(parts[-2:])

    def _is_same_host(self, raw_url: str) -> bool:
        try:
            return (urllib.parse.urlparse(raw_url).hostname or "").lower() == self.hostname
        except Exception:
            return False

    def _detect_libraries(self, body: str) -> list[dict[str, Any]]:
        detected: list[dict[str, Any]] = []
        rules = [
            ("jQuery", re.compile(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (3, 5, 0), "3.5.0", "Older jQuery versions have known DOM XSS issues (CVE-2020-11022/11023)."),
            ("Bootstrap", re.compile(r"bootstrap[-.](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)", re.I), (4, 6, 0), "4.6.0", "Older Bootstrap releases have tooltip/popover XSS advisories."),
            ("AngularJS", re.compile(r"angular(?:\.min)?\.js\?v?=?(1\.\d+\.\d+)|angular[-.](1\.\d+\.\d+)", re.I), (2, 0, 0), "EOL", "AngularJS 1.x reached End-of-Life in December 2021."),
            ("Lodash", re.compile(r"lodash[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (4, 17, 21), "4.17.21", "Older Lodash versions are affected by prototype pollution advisories."),
            ("Moment.js", re.compile(r"moment[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (2, 29, 4), "2.29.4", "Older Moment.js versions are affected by path traversal/ReDoS advisories."),
            ("Vue", re.compile(r"vue[-.](2\.\d+\.\d+)(?:\.min)?\.js", re.I), (2, 7, 16), "2.7.16", "Vue 2.x reached End-of-Life; migrate to Vue 3."),
        ]
        for name, rx, min_ver, min_str, advisory in rules:
            m = rx.search(body)
            if not m:
                continue
            ver = next((g for g in m.groups() if g), None)
            if not ver:
                continue
            outdated = name == "AngularJS" or _parse_semver(ver) < min_ver
            detected.append({
                "name": name,
                "version": ver,
                "min_safe": min_str,
                "outdated": outdated,
                "advisory": advisory,
            })
        return detected

    # ── Phase 1: Reconnaissance ───────────────────────────────────────────────

    def detect_technologies(self) -> dict[str, Any]:
        resp = self._get_home_response()
        headers = resp.get("headers") or {}
        body = resp.get("body") or ""
        body_low = body.lower()

        frameworks: list[str] = []
        languages: list[str] = []
        cms = ""

        server = str(headers.get("server", "") or "")
        powered_by = str(headers.get("x-powered-by", "") or "")

        if "wp-content/" in body_low or "wp-includes/" in body_low:
            cms = "WordPress"
        elif "drupal.settings" in body_low or "/sites/default/" in body_low:
            cms = "Drupal"
        elif "joomla" in body_low and "generator" in body_low:
            cms = "Joomla"

        if "__next_data__" in body_low or "/_next/" in body_low:
            frameworks.append("Next.js")
        if "data-reactroot" in body_low or "__react_devtools" in body_low:
            frameworks.append("React")
        if "ng-version=" in body_low:
            frameworks.append("Angular")
        if "data-v-" in body_low:
            frameworks.append("Vue.js")
        if "express" in powered_by.lower():
            frameworks.append("Express.js")
            languages.append("Node.js")
        if "php" in powered_by.lower() or "phpsessid" in str(headers.get("set-cookie", "")).lower():
            languages.append("PHP")
        if "asp.net" in powered_by.lower() or "x-aspnet-version" in headers:
            frameworks.append("ASP.NET")
        if "csrfmiddlewaretoken" in body_low:
            frameworks.append("Django")
            languages.append("Python")

        libraries = self._detect_libraries(body)
        return {
            "server": server or "Hidden",
            "powered_by": powered_by or "Hidden",
            "cms": cms,
            "frameworks": sorted(set(frameworks)),
            "languages": sorted(set(languages)),
            "libraries": libraries,
            "status_code": resp.get("status", 0),
        }

    def crawl(self, max_depth: int | None = None, max_links: int | None = None) -> dict[str, Any]:
        depth_cap = max_depth if max_depth is not None else (1 if self.scan_type == "quick" else 2)
        link_cap = max_links if max_links is not None else (12 if self.scan_type == "quick" else 30)

        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(self.base_url, 0)])
        links: list[str] = []
        forms: list[dict[str, Any]] = []
        params_map: dict[str, list[str]] = {}

        while queue and len(visited) < link_cap:
            url, depth = queue.popleft()
            clean = urllib.parse.urldefrag(url)[0]
            if clean in visited:
                continue
            visited.add(clean)

            resp = self._get_home_response() if clean.rstrip("/") == self.base_url.rstrip("/") else self._req(clean, timeout=4.0)
            body = resp.get("body") or ""
            ct = str(resp.get("headers", {}).get("content-type", "")).lower()
            if "text/html" not in ct and not re.search(r"<a\b|<form\b", body, re.I):
                continue

            # Extract links
            for m in re.finditer(r"""<a\b[^>]*href=["']([^"'#]+)["']""", body, re.I):
                href = html.unescape(m.group(1)).strip()
                if href.startswith(("javascript:", "mailto:", "tel:")):
                    continue
                abs_url = urllib.parse.urljoin(clean, href)
                if not abs_url.startswith(("http://", "https://")) or not self._is_same_host(abs_url):
                    continue
                abs_url = urllib.parse.urldefrag(abs_url)[0]
                if abs_url not in links:
                    links.append(abs_url)
                q_params = list(urllib.parse.parse_qs(urllib.parse.urlparse(abs_url).query).keys())
                if q_params:
                    params_map.setdefault(abs_url, [])
                    for p in q_params:
                        if p not in params_map[abs_url]:
                            params_map[abs_url].append(p)
                if depth < depth_cap and abs_url not in visited and len(links) <= link_cap * 3:
                    queue.append((abs_url, depth + 1))

            # Extract forms
            for fm in re.finditer(r"<form\b([^>]*)>([\s\S]*?)</form>", body, re.I):
                attrs, inner = fm.group(1), fm.group(2)
                action_m = re.search(r"""action=["']([^"']*)["']""", attrs, re.I)
                method_m = re.search(r"""method=["']([^"']*)["']""", attrs, re.I)
                action = urllib.parse.urljoin(clean, html.unescape(action_m.group(1))) if action_m else clean
                method = (method_m.group(1).upper() if method_m else "GET")
                inputs: list[dict[str, str]] = []
                for im in re.finditer(r"<input\b([^>]*)>", inner, re.I):
                    ia = im.group(1)
                    nm = re.search(r"""name=["']([^"']+)["']""", ia, re.I)
                    tm = re.search(r"""type=["']([^"']+)["']""", ia, re.I)
                    if nm:
                        inputs.append({
                            "name": nm.group(1),
                            "type": (tm.group(1).lower() if tm else "text"),
                        })
                forms.append({
                    "source_url": clean,
                    "action": action,
                    "method": method,
                    "inputs": inputs,
                })

        self._crawled_urls = links[:link_cap * 3]
        self._crawled_forms = forms[:40]
        self._crawled_params = params_map
        return {
            "pages_crawled": len(visited),
            "links": self._crawled_urls,
            "forms": self._crawled_forms,
            "parameters": params_map,
        }

    def discover_subdomains(self) -> dict[str, Any]:
        base = self._base_domain()
        if not base:
            return {"found": [], "total_checked": 0}
        prefixes = ["www", "api", "app", "dev", "staging", "admin", "portal", "mail", "cdn", "docs", "test", "blog"]
        found: list[dict[str, str]] = []
        allow_private = os.environ.get("ALLOW_PRIVATE_TARGETS", "").lower() in ("1", "true", "yes")

        def _lookup(prefix: str) -> dict[str, str] | None:
            fqdn = f"{prefix}.{base}"
            try:
                ip = socket.gethostbyname(fqdn)
                if not allow_private and is_private_or_reserved_ip(ip):
                    return None
                return {"subdomain": fqdn, "ip": ip}
            except socket.gaierror:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for item in pool.map(_lookup, prefixes):
                if item:
                    found.append(item)
        return {"found": found, "total_checked": len(prefixes)}

    def fuzz_directories(self, wordlist: str = "") -> dict[str, Any]:
        extra = [
            line.strip().lstrip("/")
            for line in re.split(r"[\r\n,]+", wordlist or self.wordlist)
            if line.strip() and len(line.strip()) < 80 and ".." not in line
        ][:25]
        paths = list(dict.fromkeys(COMMON_DIRS + extra))
        baseline = self._get_soft404_baseline()

        # Check robots.txt for extra sensitive paths
        robots_resp = self._req(f"{self.base_url}/robots.txt", timeout=3.0)
        if robots_resp.get("status") == 200 and "disallow" in (robots_resp.get("body") or "").lower():
            for dm in re.finditer(r"^\s*disallow:\s*/([^\s#]+)", robots_resp.get("body") or "", re.I | re.M):
                dp = dm.group(1).strip().rstrip("*")
                if dp and dp not in paths and len(paths) < len(COMMON_DIRS) + 35:
                    paths.append(dp)

        found: list[dict[str, Any]] = []
        interesting: list[dict[str, Any]] = []
        soft_404_filtered = 0

        def _check(p: str) -> tuple[dict[str, Any] | None, bool]:
            url = f"{self.base_url}/{p.lstrip('/')}"
            resp = self._req(url, timeout=3.5)
            status = resp.get("status", 0)
            if status in (0, 404, 410):
                return None, False
            body = resp.get("body") or ""
            if status == 200 and self._is_soft404_match(resp, baseline):
                verified, _ = self._verify_sensitive_content(p, resp)
                if not verified:
                    return None, True
            dir_listing = status == 200 and bool(re.search(r"index of /|parent directory</a", body, re.I))
            critical = False
            note = ""
            if status == 200:
                verified, vnote = self._verify_sensitive_content(p, resp)
                if verified:
                    critical = True
                    note = vnote
                elif dir_listing:
                    note = "Directory listing enabled"
                elif p.lower() == "crossdomain.xml" and 'domain="*"' in body:
                    note = "Overly permissive crossdomain.xml"
            elif status == 403:
                note = "Access restricted (HTTP 403)"
            elif status == 401:
                note = "Authentication required (HTTP 401)"
            elif status >= 500:
                note = f"Server error (HTTP {status})"

            entry = {
                "path": p,
                "url": url,
                "status": status,
                "size": len(body),
                "interesting": critical or dir_listing or status in (200, 201, 401, 403, 500),
                "directory_listing": dir_listing,
                "critical": critical,
                "note": note,
            }
            return entry, False

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for entry, filtered in pool.map(_check, paths):
                if filtered:
                    soft_404_filtered += 1
                elif entry:
                    found.append(entry)
                    if entry["interesting"]:
                        interesting.append(entry)

        return {
            "found": found,
            "total_checked": len(paths),
            "interesting": interesting,
            "soft_404_filtered": soft_404_filtered,
        }

    # ── Phase 2: Enumeration ──────────────────────────────────────────────────

    def scan_ports(self) -> dict[str, Any]:
        ports = COMMON_PORTS[:10] if self.scan_type == "quick" else COMMON_PORTS
        open_ports: list[int] = []
        closed_ports: list[int] = []

        def _probe(port: int) -> tuple[int, bool]:
            try:
                with socket.create_connection((self.hostname, port), timeout=1.2):
                    return port, True
            except OSError:
                return port, False

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            for port, is_open in pool.map(_probe, ports):
                (open_ports if is_open else closed_ports).append(port)

        return {
            "host": self.hostname,
            "ip": self.hostname,
            "open": sorted(open_ports),
            "closed": sorted(closed_ports),
            "total_scanned": len(ports),
        }

    def enumerate_services(self, open_ports: list[int]) -> dict[str, dict[str, str]]:
        services: dict[str, dict[str, str]] = {}
        for port in open_ports:
            svc, risk = PORT_SERVICES.get(port, ("Unknown", "Low"))
            banner = self._grab_banner(port)
            services[str(port)] = {"service": svc, "risk": risk, "banner": banner}
        return services

    def _grab_banner(self, port: int) -> str:
        if port == 443:
            return ""
        try:
            with socket.create_connection((self.hostname, port), timeout=1.5) as sock:
                sock.settimeout(1.5)
                if port in (80, 3000, 5000, 8000, 8080):
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {self.hostname}\r\n\r\n".encode("ascii", "ignore"))
                data = sock.recv(256).decode("utf-8", errors="ignore").strip()
                return re.sub(r"[\r\n]+", " ", data)[:140]
        except OSError:
            return ""

    def detect_os(self) -> dict[str, Any]:
        resp = self._get_home_response()
        server = str((resp.get("headers") or {}).get("server", "")).lower()
        hints: list[str] = []
        os_name = "Unknown"
        confidence = "Low"
        if any(k in server for k in ("ubuntu", "debian", "centos", "red hat", "linux")):
            os_name = "Linux"
            confidence = "Medium"
            hints.append(f"Server header indicates Linux ({server})")
        elif "win" in server or "iis" in server:
            os_name = "Windows"
            confidence = "Medium"
            hints.append(f"Server header indicates Windows ({server})")
        elif "nginx" in server or "apache" in server:
            os_name = "Linux/Unix (likely)"
            hints.append(f"Common Unix web server banner ({server})")
        return {"os": os_name, "confidence": confidence, "hints": hints}

    # ── Phase 3: Defensive Security Audits ────────────────────────────────────

    def _collect_targets(self) -> list[dict[str, Any]]:
        targets: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for url, params in self._crawled_params.items():
            for param in params:
                key = (url, param)
                if key not in seen:
                    seen.add(key)
                    targets.append({"url": url, "param": param})
        # Also include safe GET forms (never auto-submit state-changing POST forms)
        for form in self._crawled_forms:
            if form.get("method") != "GET":
                continue
            action = str(form.get("action") or self.base_url)
            if not self._is_same_host(action):
                continue
            for inp in form.get("inputs", []):
                name = inp.get("name", "")
                if not name or inp.get("type") in ("submit", "button", "reset", "image", "password", "file"):
                    continue
                sep = "&" if "?" in action else "?"
                form_url = f"{action}{sep}{urllib.parse.urlencode({name: '1'})}"
                key = (form_url, name)
                if key not in seen:
                    seen.add(key)
                    targets.append({"url": form_url, "param": name})
        return targets[:20]

    @staticmethod
    def _inject_param(raw_url: str, param: str, value: str) -> str:
        parsed = urllib.parse.urlparse(raw_url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        qs[param] = [value]
        new_query = urllib.parse.urlencode(qs, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))

    @staticmethod
    def _classify_reflection_context(body: str, probe: str) -> str:
        idx = body.find(probe)
        if idx == -1:
            return "none"
        before = body[max(0, idx - 120):idx].lower()
        if re.search(r"<script[^>]*>[^<]*$", before, re.I):
            return "script-tag"
        if "<!--" in before and "-->" not in before:
            return "html-comment"
        if re.search(r"""<[a-z][^>]*=["'][^"']*$""", before, re.I):
            return "html-attribute"
        return "html-body"

    def test_xss(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        targets = self._collect_targets()
        canary = f"vx{secrets.token_hex(4)}"
        probe_full = f'{canary}"\'<>'
        probe_quote = f'{canary}"\''

        for t in targets:
            url, param = t["url"], t["param"]
            base_resp = self._req(url, timeout=3.5)
            base_body = base_resp.get("body") or ""
            if canary in base_body:
                continue

            test_url = self._inject_param(url, param, probe_full)
            resp = self._req(test_url, timeout=3.5)
            body = resp.get("body") or ""
            if not body:
                continue
            ct = str(resp.get("headers", {}).get("content-type", "")).lower()
            if "json" in ct or "text/plain" in ct:
                continue

            if probe_full in body:
                ctx = self._classify_reflection_context(body, probe_full)
                sev = "Critical" if ctx == "script-tag" else "High"
                cvss = 9.6 if ctx == "script-tag" else 7.5
                findings.append(_finding({
                    "type": f"Reflected XSS Risk ({ctx})",
                    "url": url,
                    "parameter": param,
                    "confidence": "Confirmed",
                    "cwe": "CWE-79",
                    "owasp": "A05:2025",
                    "description": f"Parameter '{param}' reflects unencoded special characters (<, >, \", ') inside {ctx} context.",
                    "evidence": f"Canary '{probe_full}' reflected unencoded in {ctx}.",
                    "severity": sev,
                    "cvss": cvss,
                    "remediation": "Contextually HTML/JS-encode all untrusted output and deploy a nonce-based Content-Security-Policy.",
                }))
            elif probe_quote in body:
                ctx = self._classify_reflection_context(body, probe_quote)
                if ctx in ("html-attribute", "script-tag"):
                    findings.append(_finding({
                        "type": f"Partial Reflection / Quote Escape Risk ({ctx})",
                        "url": url,
                        "parameter": param,
                        "confidence": "High",
                        "cwe": "CWE-79",
                        "owasp": "A05:2025",
                        "description": f"Angle brackets are encoded, but quote characters reflect unencoded inside {ctx}.",
                        "evidence": f"Canary '{probe_quote}' reflected with unencoded quotes.",
                        "severity": "Medium",
                        "cvss": 5.4,
                        "remediation": "Encode double and single quotes (&quot;, &#39;) in addition to angle brackets.",
                    }))
        return {"findings": findings}

    def test_sqli(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        for t in self._collect_targets():
            url, param = t["url"], t["param"]
            base_resp = self._req(url, timeout=3.5)
            base_body = base_resp.get("body") or ""
            baseline_hits = {name for name, rx in SQL_ERROR_SIGNATURES if rx.search(base_body)}

            test_url = self._inject_param(url, param, "1'\"")
            resp = self._req(test_url, timeout=3.5)
            body = resp.get("body") or ""
            if not body:
                continue

            for db_name, rx in SQL_ERROR_SIGNATURES:
                if db_name in baseline_hits:
                    continue
                m = rx.search(body)
                if m:
                    findings.append(_finding({
                        "type": f"SQL Injection Error Leakage ({db_name})",
                        "url": url,
                        "parameter": param,
                        "confidence": "Confirmed",
                        "cwe": "CWE-89",
                        "owasp": "A05:2025",
                        "description": f"Quote probe in parameter '{param}' triggered a new {db_name} error signature not present in baseline.",
                        "evidence": f"Matched error signature: {m.group(0)[:120]}",
                        "severity": "Critical",
                        "cvss": 9.8,
                        "remediation": "Use parameterized queries/prepared statements and suppress detailed database errors in production.",
                    }))
                    break
        return {"findings": findings}

    def test_lfi(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        risky = {"file", "page", "path", "template", "include", "doc", "document", "view", "download", "dir", "folder"}
        tested = 0
        for t in self._collect_targets():
            if t["param"].lower() not in risky:
                continue
            tested += 1
            findings.append(_finding({
                "type": "File / Path Parameter Hygiene Review Recommended",
                "url": t["url"],
                "parameter": t["param"],
                "confidence": "Medium",
                "cwe": "CWE-22",
                "owasp": "A01:2025",
                "description": f"Parameter '{t['param']}' suggests dynamic file or template selection; confirm strict allowlist validation.",
                "severity": "Low",
                "cvss": 3.7,
                "remediation": "Map user inputs to an explicit server-side allowlist and canonicalize resolved paths.",
            }))
        return {"findings": findings, "targets_tested": tested, "total_found": len(findings)}

    def test_idor(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        risky = re.compile(r"^(?:id|user_?id|account_?id|order_?id|invoice_?id|doc_?id|uid|profile_?id|member_?id)$", re.I)
        for t in self._collect_targets():
            if risky.match(t["param"]):
                findings.append(_finding({
                    "type": "Direct Object Reference Parameter Review",
                    "url": t["url"],
                    "parameter": t["param"],
                    "confidence": "Low",
                    "cwe": "CWE-639",
                    "owasp": "A01:2025",
                    "description": f"Parameter '{t['param']}' references a resource identifier; verify server-side ownership checks prevent horizontal access.",
                    "severity": "Low",
                    "cvss": 3.5,
                    "remediation": "Enforce server-side authorization checks verifying the authenticated user owns the requested object ID.",
                }))
        return {"findings": findings}

    def check_csrf(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        checked = 0
        token_rx = re.compile(r"(csrf|xsrf|authenticity_token|__requestverificationtoken|_token)", re.I)
        for form in self._crawled_forms:
            if form.get("method") != "POST":
                continue
            checked += 1
            has_token = any(token_rx.search(i.get("name", "")) for i in form.get("inputs", []))
            if not has_token:
                findings.append(_finding({
                    "type": "POST Form Missing Anti-CSRF Token",
                    "url": form.get("source_url", self.base_url),
                    "confidence": "High",
                    "cwe": "CWE-352",
                    "owasp": "A01:2025",
                    "description": f"A POST form submitting to {form.get('action')} lacks a recognizable anti-CSRF token input.",
                    "severity": "Medium",
                    "cvss": 5.4,
                    "remediation": "Include a per-session unpredictable CSRF token on all state-changing POST forms and verify Origin/Referer headers.",
                }))
        return {"findings": findings, "forms_checked": checked}

    def check_open_redirect(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        redir_names = re.compile(r"^(?:redirect|redirect_uri|redirect_url|next|url|return|return_to|returnurl|dest|destination|goto|continue)$", re.I)
        test_target = "https://example.invalid/vapt-check"
        for t in self._collect_targets():
            if not redir_names.match(t["param"]):
                continue
            test_url = self._inject_param(t["url"], t["param"], test_target)
            resp = self._req(test_url, timeout=3.5)
            loc = str((resp.get("headers") or {}).get("location", ""))
            if resp.get("status") in (301, 302, 303, 307, 308) and loc:
                resolved_host = (urllib.parse.urlparse(urllib.parse.urljoin(test_url, loc)).hostname or "").lower()
                if resolved_host == "example.invalid":
                    findings.append(_finding({
                        "type": "Open Redirect Vulnerability",
                        "url": t["url"],
                        "parameter": t["param"],
                        "confidence": "Confirmed",
                        "cwe": "CWE-601",
                        "owasp": "A01:2025",
                        "description": f"Parameter '{t['param']}' redirects directly to an arbitrary external host.",
                        "evidence": f"HTTP {resp['status']} Location: {loc[:140]}",
                        "severity": "Medium",
                        "cvss": 6.1,
                        "remediation": "Restrict redirects to relative paths or an explicit server-side allowlist of trusted hosts.",
                    }))
        return {"findings": findings}

    def _audit_csp(self, csp: str) -> tuple[list[dict[str, Any]], bool]:
        findings: list[dict[str, Any]] = []
        directives: dict[str, list[str]] = {}
        for raw_part in csp.split(";"):
            part = raw_part.strip()
            if not part:
                continue
            tokens = part.split()
            directives[tokens[0].lower()] = tokens[1:]

        script_src = directives.get("script-src") or directives.get("default-src") or []
        has_nonce = any(re.match(r"^'(?:nonce|sha256|sha384|sha512)-", t, re.I) for t in script_src)
        has_strict_dyn = "'strict-dynamic'" in script_src

        if "'unsafe-eval'" in script_src:
            findings.append(_finding({
                "type": "CSP Allows 'unsafe-eval'",
                "header": "content-security-policy",
                "confidence": "Confirmed",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "CSP script-src/default-src permits 'unsafe-eval', allowing dynamic string-to-code execution.",
                "evidence": " ".join(script_src)[:140],
                "severity": "Medium",
                "cvss": 5.3,
                "remediation": "Remove 'unsafe-eval' and refactor eval()/new Function() usage.",
            }))
        if "'unsafe-inline'" in script_src and not has_nonce and not has_strict_dyn:
            findings.append(_finding({
                "type": "CSP Allows 'unsafe-inline' Scripts Without Nonce/Hash",
                "header": "content-security-policy",
                "confidence": "Confirmed",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "Inline scripts are allowed globally without cryptographic nonces or hashes, weakening XSS protection.",
                "evidence": " ".join(script_src)[:140],
                "severity": "Medium",
                "cvss": 5.4,
                "remediation": "Use per-request nonces ('nonce-...') or SHA-256 hashes instead of 'unsafe-inline'.",
            }))
        if "*" in script_src or ("data:" in script_src and not has_strict_dyn):
            findings.append(_finding({
                "type": "CSP Permits Wildcard or data: Script Sources",
                "header": "content-security-policy",
                "confidence": "Confirmed",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "Overly broad script sources allow loading scripts from arbitrary origins or data URIs.",
                "evidence": " ".join(script_src)[:140],
                "severity": "Medium",
                "cvss": 5.4,
                "remediation": "Restrict script-src to explicit trusted origins or nonces.",
            }))
        elif "*" in directives.get("default-src", []):
            findings.append(_finding({
                "type": "CSP Uses Overly Broad default-src Wildcard (*)",
                "header": "content-security-policy",
                "confidence": "Confirmed",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "CSP default-src is set to '*', allowing uncovered directives (connect-src, frame-src, img-src) from any origin.",
                "evidence": " ".join(directives["default-src"])[:140],
                "severity": "Medium",
                "cvss": 4.8,
                "remediation": "Set default-src 'self' (or 'none') and explicitly allowlist only required origins.",
            }))
        if "object-src" not in directives or ("'none'" not in directives["object-src"] and "default-src" not in directives):
            findings.append(_finding({
                "type": "CSP Missing object-src 'none'",
                "header": "content-security-policy",
                "confidence": "High",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "CSP does not explicitly block legacy plugin objects via object-src 'none'.",
                "severity": "Low",
                "cvss": 2.6,
                "remediation": "Add object-src 'none' to your Content-Security-Policy.",
            }))
        if "base-uri" not in directives:
            findings.append(_finding({
                "type": "CSP Missing base-uri Directive",
                "header": "content-security-policy",
                "confidence": "High",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "Without base-uri, injected <base> tags could hijack relative script URLs.",
                "severity": "Low",
                "cvss": 2.6,
                "remediation": "Add base-uri 'self' (or 'none') to your Content-Security-Policy.",
            }))
        if "form-action" not in directives:
            findings.append(_finding({
                "type": "CSP Missing form-action Directive",
                "header": "content-security-policy",
                "confidence": "High",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "Without form-action, injected HTML forms could submit user data to external attacker domains.",
                "severity": "Low",
                "cvss": 2.9,
                "remediation": "Add form-action 'self' (plus any trusted payment/SSO targets) to your CSP.",
            }))
        if "frame-ancestors" in directives and "*" in directives["frame-ancestors"]:
            findings.append(_finding({
                "type": "CSP frame-ancestors Allows Any Origin (*)",
                "header": "content-security-policy",
                "confidence": "Confirmed",
                "cwe": "CWE-1021",
                "owasp": "A02:2025",
                "description": "frame-ancestors '*' allows any website to embed this application in an iframe (clickjacking risk).",
                "severity": "Medium",
                "cvss": 4.3,
                "remediation": "Restrict frame-ancestors to 'none' or 'self'.",
            }))
        if self.base_url.startswith("https") and "upgrade-insecure-requests" not in directives:
            findings.append(_finding({
                "type": "CSP Missing upgrade-insecure-requests Directive",
                "header": "content-security-policy",
                "confidence": "Medium",
                "cwe": "CWE-319",
                "owasp": "A04:2025",
                "description": "Adding upgrade-insecure-requests instructs browsers to transparently upgrade legacy http:// subresources.",
                "severity": "Low",
                "cvss": 2.0,
                "remediation": "Include upgrade-insecure-requests in your HTTPS Content-Security-Policy.",
            }))
        return findings, "frame-ancestors" in directives

    def check_headers(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        resp = self._get_home_response()
        if not resp or resp.get("status", 0) == 0:
            return {"findings": findings, "headers_checked": 0}

        headers = {k.lower(): v for k, v in (resp.get("headers") or {}).items()}
        is_https = self.base_url.startswith("https")

        csp = str(headers.get("content-security-policy", "") or "")
        has_frame_ancestors = False
        if csp:
            csp_findings, has_frame_ancestors = self._audit_csp(csp)
            findings.extend(csp_findings)

        if not is_https:
            redirs = resp.get("redirect_chain") or []
            first = redirs[0] if redirs else None
            upgrades = bool(first and str(first.get("location", "")).lower().startswith("https://"))
            if not upgrades:
                findings.append(_finding({
                    "type": "Missing HTTP to HTTPS Redirect",
                    "header": "Location",
                    "confidence": "Confirmed",
                    "cwe": "CWE-319",
                    "owasp": "A04:2025",
                    "description": "HTTP endpoint does not redirect clients to HTTPS, allowing cleartext traffic.",
                    "severity": "High",
                    "cvss": 7.5,
                    "remediation": "Configure a permanent HTTP 301/308 redirect from HTTP to HTTPS.",
                }))
            elif first["status"] not in (301, 308):
                findings.append(_finding({
                    "type": "Non-Permanent HTTP to HTTPS Redirect",
                    "header": "Location",
                    "confidence": "Confirmed",
                    "cwe": "CWE-319",
                    "owasp": "A04:2025",
                    "description": f"HTTP redirects to HTTPS using HTTP {first['status']} instead of permanent 301/308.",
                    "severity": "Low",
                    "cvss": 2.5,
                    "remediation": "Use HTTP 301 or 308 for HTTP-to-HTTPS redirection.",
                }))

        required = [
            ("content-security-policy", "High", 6.1, "CWE-693", "A02:2025", "Missing Content-Security-Policy — increases blast radius of script injection.", "Deploy Content-Security-Policy starting with default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'."),
            ("x-content-type-options", "Medium", 3.7, "CWE-16", "A02:2025", "Missing X-Content-Type-Options — browsers may MIME-sniff responses.", "Add header: X-Content-Type-Options: nosniff"),
            ("referrer-policy", "Low", 3.1, "CWE-200", "A02:2025", "Missing Referrer-Policy — full URLs containing tokens may leak in Referer headers.", "Add header: Referrer-Policy: strict-origin-when-cross-origin"),
            ("permissions-policy", "Low", 2.6, "CWE-16", "A02:2025", "Missing Permissions-Policy — browser APIs are unrestricted.", "Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()"),
            ("cross-origin-opener-policy", "Low", 2.6, "CWE-1021", "A02:2025", "Missing Cross-Origin-Opener-Policy — window.opener isolation is not enforced.", "Add header: Cross-Origin-Opener-Policy: same-origin"),
        ]
        if not has_frame_ancestors:
            required.append(("x-frame-options", "Medium", 4.3, "CWE-1021", "A02:2025", "Missing X-Frame-Options and CSP frame-ancestors — clickjacking risk.", "Add header: X-Frame-Options: DENY or CSP frame-ancestors 'self'."))
        if is_https:
            required.append(("strict-transport-security", "Medium", 5.9, "CWE-319", "A04:2025", "Missing HSTS — clients may downgrade initial connections to plain HTTP.", "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"))

        for hdr, sev, cvss, cwe, owasp, desc, rem in required:
            if hdr not in headers:
                findings.append(_finding({
                    "type": "Missing Security Header",
                    "header": hdr,
                    "confidence": "Confirmed",
                    "cwe": cwe,
                    "owasp": owasp,
                    "description": desc,
                    "severity": sev,
                    "cvss": cvss,
                    "remediation": rem,
                }))

        if is_https and "strict-transport-security" in headers:
            hsts = str(headers["strict-transport-security"])
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            if m and int(m.group(1)) < 31536000:
                findings.append(_finding({
                    "type": "Short HSTS max-age",
                    "header": "strict-transport-security",
                    "confidence": "Confirmed",
                    "cwe": "CWE-319",
                    "owasp": "A04:2025",
                    "description": f"HSTS max-age is {m.group(1)}s (recommended: at least 31536000s / 1 year).",
                    "severity": "Low",
                    "cvss": 3.1,
                    "remediation": "Increase HSTS max-age to at least 31536000 and add includeSubDomains.",
                }))
            if "includesubdomains" not in hsts.lower():
                findings.append(_finding({
                    "type": "HSTS Missing includeSubDomains Directive",
                    "header": "strict-transport-security",
                    "confidence": "Confirmed",
                    "cwe": "CWE-319",
                    "owasp": "A04:2025",
                    "description": "HSTS does not protect subdomains against initial HTTP downgrade attacks.",
                    "severity": "Low",
                    "cvss": 2.4,
                    "remediation": "Append includeSubDomains to your Strict-Transport-Security header once all subdomains support HTTPS.",
                }))
        elif not is_https and "strict-transport-security" in headers:
            findings.append(_finding({
                "type": "HSTS Header Sent Over Plain HTTP",
                "header": "strict-transport-security",
                "confidence": "Confirmed",
                "cwe": "CWE-319",
                "owasp": "A04:2025",
                "description": "Per RFC 6797, browsers ignore Strict-Transport-Security headers received over unencrypted HTTP.",
                "severity": "Low",
                "cvss": 2.6,
                "remediation": "Serve HSTS exclusively over HTTPS responses after permanently redirecting HTTP to HTTPS.",
            }))

        # Detect invalid X-Frame-Options: ALLOWALL
        xfo = str(headers.get("x-frame-options", "")).strip().upper()
        if xfo == "ALLOWALL" and not has_frame_ancestors:
            findings.append(_finding({
                "type": "Insecure X-Frame-Options Value (ALLOWALL)",
                "header": "x-frame-options",
                "confidence": "Confirmed",
                "cwe": "CWE-1021",
                "owasp": "A02:2025",
                "description": "X-Frame-Options: ALLOWALL disables clickjacking protection.",
                "severity": "Medium",
                "cvss": 4.3,
                "remediation": "Set X-Frame-Options: DENY or SAMEORIGIN and enforce CSP frame-ancestors.",
            }))

        # Verbose technology / debug header disclosure
        for leak_hdr, label in (
            ("server", "Server Version Banner Disclosed"),
            ("x-powered-by", "X-Powered-By Version Disclosed"),
            ("x-aspnet-version", "ASP.NET Version Disclosed"),
            ("x-debug-token", "Framework Debug Token Exposed"),
            ("x-symfony-debug", "Symfony Debug Header Exposed"),
        ):
            val = str(headers.get(leak_hdr, "")).strip()
            if not val:
                continue
            if leak_hdr == "server" and not re.search(r"\d+\.\d+", val):
                continue
            findings.append(_finding({
                "type": label,
                "header": leak_hdr,
                "confidence": "Confirmed",
                "cwe": "CWE-200",
                "owasp": "A02:2025",
                "description": f"Response header '{leak_hdr}: {val[:80]}' reveals backend technology or debug details.",
                "evidence": f"{leak_hdr}: {val[:80]}",
                "severity": "Medium" if "debug" in leak_hdr else "Low",
                "cvss": 5.3 if "debug" in leak_hdr else 2.6,
                "remediation": f"Suppress or mask the '{leak_hdr}' header in production web server configuration.",
            }))

        # Check Cache-Control: no-store on discovered auth/login/admin pages
        auth_pages = [
            u for u in self._crawled_urls
            if re.search(r"/(?:login|signin|auth|account|profile|admin|settings|dashboard)(?:[/?#]|$)", u, re.I)
        ][:3]
        for auth_url in auth_pages:
            ar = self._req(auth_url, timeout=3.0)
            cc = str((ar.get("headers") or {}).get("cache-control", "")).lower()
            if ar.get("status") == 200 and "no-store" not in cc:
                findings.append(_finding({
                    "type": "Sensitive Page Missing Cache-Control: no-store",
                    "url": auth_url,
                    "header": "cache-control",
                    "confidence": "High",
                    "cwe": "CWE-525",
                    "owasp": "A02:2025",
                    "description": f"Sensitive page '{auth_url}' does not prevent shared/browser caching via Cache-Control: no-store.",
                    "evidence": f"Cache-Control: {cc or '(missing)'}",
                    "severity": "Low",
                    "cvss": 3.1,
                    "remediation": "Set Cache-Control: no-store, private on authenticated, login, and admin responses.",
                }))
                break

        # Per-cookie security audit
        raw_cookies = headers.get("set-cookie") or []
        if isinstance(raw_cookies, str):
            raw_cookies = [raw_cookies]
        for cookie_hdr in raw_cookies:
            parts = [p.strip() for p in cookie_hdr.split(";") if p.strip()]
            if not parts or "=" not in parts[0]:
                continue
            name = parts[0].split("=", 1)[0].strip()
            attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
            is_session = bool(re.search(r"(sess|sid|auth|token|jwt|connect\.sid|phpsessid)", name, re.I))
            if is_https and "secure" not in attrs:
                findings.append(_finding({
                    "type": "Cookie Missing Secure Flag",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "Confirmed",
                    "cwe": "CWE-614",
                    "owasp": "A07:2025",
                    "description": f'Cookie "{name}" may be transmitted over unencrypted HTTP connections.',
                    "severity": "High" if is_session else "Medium",
                    "cvss": 6.5 if is_session else 4.3,
                    "remediation": "Set the Secure attribute on all cookies served over HTTPS.",
                }))
            if is_session and "httponly" not in attrs:
                findings.append(_finding({
                    "type": "Session Cookie Missing HttpOnly Flag",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "Confirmed",
                    "cwe": "CWE-1004",
                    "owasp": "A07:2025",
                    "description": f'Session cookie "{name}" is accessible to client-side JavaScript.',
                    "severity": "Medium",
                    "cvss": 5.4,
                    "remediation": "Add the HttpOnly flag to session and authentication cookies.",
                }))
            if is_session and attrs.get("domain", "").startswith("."):
                findings.append(_finding({
                    "type": "Overly Broad Session Cookie Domain Scope",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "High",
                    "cwe": "CWE-565",
                    "owasp": "A07:2025",
                    "description": f'Session cookie "{name}" uses leading-dot Domain ({attrs["domain"]}), exposing it to all subdomains.',
                    "severity": "Low",
                    "cvss": 3.5,
                    "remediation": "Omit the Domain attribute so the cookie is host-only (and prefer the __Host- prefix).",
                }))
            if "samesite" not in attrs:
                findings.append(_finding({
                    "type": "Cookie Missing SameSite Attribute",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "Confirmed",
                    "cwe": "CWE-1275",
                    "owasp": "A07:2025",
                    "description": f'Cookie "{name}" does not explicitly declare a SameSite policy.',
                    "severity": "Low",
                    "cvss": 3.5,
                    "remediation": "Set SameSite=Lax or SameSite=Strict on cookies.",
                }))
            elif attrs["samesite"].lower() == "none" and "secure" not in attrs:
                findings.append(_finding({
                    "type": "Invalid SameSite=None Cookie Without Secure Flag",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "Confirmed",
                    "cwe": "CWE-614",
                    "owasp": "A07:2025",
                    "description": f'Cookie "{name}" sets SameSite=None without Secure.',
                    "severity": "Medium",
                    "cvss": 4.8,
                    "remediation": "Pair SameSite=None with the Secure flag.",
                }))
            if name.startswith("__Host-") and ("secure" not in attrs or attrs.get("path") != "/" or "domain" in attrs):
                findings.append(_finding({
                    "type": "Invalid __Host- Cookie Prefix Configuration",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "Confirmed",
                    "cwe": "CWE-614",
                    "owasp": "A07:2025",
                    "description": f'Cookie "{name}" uses __Host- prefix but violates requirements (must have Secure, Path=/, and no Domain).',
                    "severity": "Medium",
                    "cvss": 4.3,
                    "remediation": "Ensure __Host- cookies include Secure, Path=/, and omit Domain.",
                }))
            elif name.startswith("__Secure-") and "secure" not in attrs:
                findings.append(_finding({
                    "type": "Invalid __Secure- Cookie Prefix Configuration",
                    "header": f"Set-Cookie ({name})",
                    "confidence": "Confirmed",
                    "cwe": "CWE-614",
                    "owasp": "A07:2025",
                    "description": f'Cookie "{name}" uses __Secure- prefix without the mandatory Secure attribute.',
                    "severity": "Medium",
                    "cvss": 4.3,
                    "remediation": "Add Secure to all __Secure- prefixed cookies.",
                }))

        # CORS misconfiguration checks (null, arbitrary, prefix, suffix, wildcard+credentials)
        test_origins = [
            "null",
            "https://evil.example.invalid",
            f"https://{self.hostname}.evil.example.invalid",
            f"https://evil{self.hostname}",
        ]
        for orig in test_origins:
            c_resp = self._req(self.base_url, extra_headers={"Origin": orig}, timeout=3.0)
            ch = {k.lower(): str(v) for k, v in (c_resp.get("headers") or {}).items()}
            acao = ch.get("access-control-allow-origin", "").strip()
            acac = ch.get("access-control-allow-credentials", "").strip().lower()
            if acao == "*" and acac == "true":
                findings.append(_finding({
                    "type": "CORS Wildcard Origin Combined with Credentials",
                    "header": "Access-Control-Allow-Origin",
                    "confidence": "Confirmed",
                    "cwe": "CWE-942",
                    "owasp": "A01:2025",
                    "description": "Server returned ACAO: * alongside Access-Control-Allow-Credentials: true.",
                    "severity": "High",
                    "cvss": 7.5,
                    "remediation": "Never combine wildcard CORS origins with credentials; validate against an explicit allowlist.",
                }))
                break
            if acao == orig and acac == "true":
                if orig == "null":
                    label = "CORS Null Origin Trust with Credentials"
                elif orig.startswith("https://evil.example"):
                    label = "CORS Arbitrary Origin Reflection with Credentials"
                else:
                    label = "CORS Substring/Prefix Origin Bypass with Credentials"
                findings.append(_finding({
                    "type": label,
                    "header": "Access-Control-Allow-Origin",
                    "confidence": "Confirmed",
                    "cwe": "CWE-942",
                    "owasp": "A01:2025",
                    "description": f"Server returned ACAO: {acao} alongside Access-Control-Allow-Credentials: true for Origin: {orig}.",
                    "severity": "High",
                    "cvss": 7.5,
                    "remediation": "Validate Origin strictly against an exact server-side allowlist and never trust 'null' with credentials.",
                }))
                break

        # Risky HTTP methods check + non-destructive TRACE echo verification
        opt_resp = self._req(self.base_url, method="OPTIONS", timeout=3.0)
        allow = str((opt_resp.get("headers") or {}).get("allow", "")).upper()
        for method in ("TRACE", "TRACK", "PUT", "DELETE", "CONNECT"):
            if re.search(rf"\b{method}\b", allow):
                sev = "Medium" if method in ("TRACE", "TRACK", "CONNECT") else "Low"
                findings.append(_finding({
                    "type": f"Potentially Risky HTTP Method Enabled ({method})",
                    "header": "Allow",
                    "confidence": "High",
                    "cwe": "CWE-749",
                    "owasp": "A02:2025",
                    "description": f"Server advertises {method} in the Allow header.",
                    "evidence": f"Allow: {allow[:120]}",
                    "severity": sev,
                    "cvss": 5.3 if sev == "Medium" else 3.7,
                    "remediation": f"Disable HTTP {method} if not explicitly required and enforce authentication on write methods.",
                }))

        trace_canary = f"VaptTrace-{secrets.token_hex(4)}"
        trace_resp = self._req(self.base_url, method="TRACE", extra_headers={"X-Vapt-Trace": trace_canary}, timeout=2.5)
        if trace_resp.get("status") == 200 and trace_canary in (trace_resp.get("body") or ""):
            findings.append(_finding({
                "type": "Confirmed HTTP TRACE Reflection (Cross-Site Tracing Risk)",
                "header": "TRACE",
                "confidence": "Confirmed",
                "cwe": "CWE-693",
                "owasp": "A02:2025",
                "description": "Server reflects custom request headers verbatim in HTTP TRACE responses.",
                "severity": "Medium",
                "cvss": 5.8,
                "remediation": "Disable HTTP TRACE on the web server and upstream reverse proxy.",
            }))

        return {"findings": findings, "headers_checked": len(headers)}

    def check_ssl(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        info: dict[str, Any] = {"enabled": False}
        if not self.base_url.startswith("https"):
            findings.append(_finding({
                "type": "Unencrypted HTTP Transport",
                "confidence": "Confirmed",
                "cwe": "CWE-319",
                "owasp": "A04:2025",
                "description": "Target uses plain HTTP without TLS encryption.",
                "severity": "High",
                "cvss": 7.5,
                "remediation": "Deploy a valid TLS certificate and redirect all HTTP traffic to HTTPS.",
            }))
            return {"info": info, "findings": findings}

        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((self.hostname, self.port), timeout=5.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert() or {}
                    cipher = ssock.cipher() or ("", "", 0)
                    proto = ssock.version() or "Unknown"
                    days_rem = None
                    not_after = cert.get("notAfter")
                    if not_after:
                        expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                        days_rem = (expires - dt.datetime.now(dt.timezone.utc)).days
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    san = cert.get("subjectAltName") or ()
                    info = {
                        "enabled": True,
                        "version": proto,
                        "cipher": cipher[0],
                        "days_remaining": days_rem,
                        "san_count": len(san),
                        "subject": subject.get("commonName", ""),
                        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                    }
                    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                        findings.append(_finding({
                            "type": f"Deprecated TLS Protocol ({proto})",
                            "confidence": "Confirmed",
                            "cwe": "CWE-327",
                            "owasp": "A04:2025",
                            "description": f"Server negotiated legacy protocol {proto}.",
                            "severity": "High",
                            "cvss": 7.4,
                            "remediation": "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3.",
                        }))
                    if re.search(r"(RC4|DES|3DES|NULL|EXPORT|MD5)", cipher[0], re.I):
                        findings.append(_finding({
                            "type": f"Weak TLS Cipher Suite ({cipher[0]})",
                            "confidence": "Confirmed",
                            "cwe": "CWE-327",
                            "owasp": "A04:2025",
                            "description": f"Weak cipher negotiated: {cipher[0]}.",
                            "severity": "High",
                            "cvss": 7.0,
                            "remediation": "Restrict TLS cipher suites to modern AEAD ciphers (AES-GCM, ChaCha20-Poly1305).",
                        }))
                    elif "CBC" in cipher[0].upper():
                        findings.append(_finding({
                            "type": f"Legacy CBC Cipher Suite Negotiated ({cipher[0]})",
                            "confidence": "Confirmed",
                            "cwe": "CWE-327",
                            "owasp": "A04:2025",
                            "description": "Server negotiated a CBC-mode cipher suite instead of modern AEAD (GCM/ChaCha20).",
                            "severity": "Low",
                            "cvss": 3.7,
                            "remediation": "Prefer TLS 1.3 and AEAD cipher suites (ECDHE-*-AES-GCM / CHACHA20-POLY1305).",
                        }))
                    if days_rem is not None:
                        if days_rem < 0:
                            findings.append(_finding({
                                "type": "TLS Certificate Expired",
                                "confidence": "Confirmed",
                                "cwe": "CWE-295",
                                "owasp": "A04:2025",
                                "description": f"Certificate expired {abs(days_rem)} day(s) ago.",
                                "severity": "Critical",
                                "cvss": 9.1,
                                "remediation": "Renew and deploy a valid TLS certificate immediately.",
                            }))
                        elif days_rem < 14:
                            findings.append(_finding({
                                "type": "TLS Certificate Expiring Imminently",
                                "confidence": "Confirmed",
                                "cwe": "CWE-295",
                                "owasp": "A04:2025",
                                "description": f"Certificate expires in {days_rem} day(s).",
                                "severity": "High",
                                "cvss": 7.0,
                                "remediation": "Renew the TLS certificate immediately and automate renewal.",
                            }))
                        elif days_rem < 30:
                            findings.append(_finding({
                                "type": "TLS Certificate Expiring Soon",
                                "confidence": "Confirmed",
                                "cwe": "CWE-295",
                                "owasp": "A04:2025",
                                "description": f"Certificate expires in {days_rem} day(s).",
                                "severity": "Medium",
                                "cvss": 4.8,
                                "remediation": "Renew the TLS certificate before expiration.",
                            }))
        except ssl.SSLCertVerificationError as exc:
            msg = str(exc)
            is_self_signed = "self-signed" in msg.lower() or "self signed" in msg.lower()
            findings.append(_finding({
                "type": "Self-Signed TLS Certificate Detected" if is_self_signed else "TLS Certificate Validation Failed",
                "confidence": "Confirmed",
                "cwe": "CWE-295",
                "owasp": "A04:2025",
                "description": msg,
                "severity": "High",
                "cvss": 7.4,
                "remediation": "Install a trusted CA-signed certificate matching the target hostname.",
            }))
        except OSError as exc:
            info["error"] = str(exc)

        # Actively test whether deprecated TLS 1.0 / 1.1 is still accepted
        if info.get("enabled") and info.get("version") not in ("TLSv1", "TLSv1.1", "SSLv3"):
            for label, ver_const in (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
                if ver_const is None:
                    continue
                try:
                    legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    legacy_ctx.check_hostname = False
                    legacy_ctx.verify_mode = ssl.CERT_NONE
                    legacy_ctx.maximum_version = ver_const
                    legacy_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                    with socket.create_connection((self.hostname, self.port), timeout=2.5) as lsock:
                        with legacy_ctx.wrap_socket(lsock, server_hostname=self.hostname):
                            findings.append(_finding({
                                "type": f"Server Still Accepts Deprecated {label}",
                                "confidence": "Confirmed",
                                "cwe": "CWE-327",
                                "owasp": "A04:2025",
                                "description": f"Although modern TLS is preferred, the server still allows {label} handshakes.",
                                "severity": "Medium",
                                "cvss": 5.3,
                                "remediation": "Disable TLS 1.0 and TLS 1.1 in server/load-balancer TLS policy.",
                            }))
                            break
                except (ssl.SSLError, OSError, ValueError):
                    pass

        return {"info": info, "findings": findings}

    def check_client_exposure(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        resp = self._get_home_response()
        body = resp.get("body") or ""
        if not body:
            return {"findings": findings, "checked": 0, "sri_missing": 0, "source_maps_exposed": 0}

        is_https = self.base_url.startswith("https")

        # 1. Subresource Integrity (SRI)
        tags = (
            re.findall(r"""<script[^>]+src=["']https?://[^"']+["'][^>]*>""", body, re.I)
            + re.findall(r"""<link[^>]+rel=["'][^"']*stylesheet[^"']*["'][^>]+href=["']https?://[^"']+["'][^>]*>""", body, re.I)
        )
        missing_hosts: set[str] = set()
        sri_missing = 0
        for tag in tags:
            um = re.search(r"""(?:src|href)=["'](https?://[^"']+)["']""", tag, re.I)
            if not um:
                continue
            host = (urllib.parse.urlparse(um.group(1)).hostname or "").lower()
            if host and host != self.hostname and not re.search(r"""integrity\s*=\s*["']sha(?:256|384|512)-""", tag, re.I):
                sri_missing += 1
                missing_hosts.add(host)
        if sri_missing > 0:
            findings.append(_finding({
                "type": "External Assets Missing Subresource Integrity (SRI)",
                "url": self.base_url,
                "confidence": "Confirmed",
                "cwe": "CWE-829",
                "owasp": "A03:2025",
                "description": f"{sri_missing} third-party script/stylesheet tag(s) lack SRI hashes ({', '.join(sorted(missing_hosts)[:5])}).",
                "evidence": f"Hosts without integrity attribute: {', '.join(sorted(missing_hosts)[:6])}",
                "severity": "Medium",
                "cvss": 4.8,
                "remediation": 'Add integrity="sha384-..." and crossorigin="anonymous" to external CDN assets.',
            }))

        # 2. Mixed content
        if is_https:
            mixed = re.findall(r"""<(?:script|iframe|link)[^>]+(?:src|href)=["']http://[^"']+["']""", body, re.I)
            if mixed:
                findings.append(_finding({
                    "type": "Active Mixed Content on HTTPS Page",
                    "url": self.base_url,
                    "confidence": "Confirmed",
                    "cwe": "CWE-319",
                    "owasp": "A04:2025",
                    "description": f"{len(mixed)} active resource(s) load over plain http:// from an HTTPS page.",
                    "evidence": " | ".join(s[:90] for s in mixed[:3]),
                    "severity": "High",
                    "cvss": 6.5,
                    "remediation": "Switch all embedded scripts, stylesheets, and iframes to https:// URLs.",
                }))

        # 3. Password forms submitting over HTTP (crawled + inline HTML)
        flagged_pw = False
        for form in self._crawled_forms:
            if any(i.get("type") == "password" for i in form.get("inputs", [])) and str(form.get("action", "")).lower().startswith("http://"):
                findings.append(_finding({
                    "type": "Password Form Submits Over Unencrypted HTTP",
                    "url": form.get("source_url", self.base_url),
                    "confidence": "Confirmed",
                    "cwe": "CWE-319",
                    "owasp": "A07:2025",
                    "description": f"Password form submits credentials to {form.get('action')} over cleartext HTTP.",
                    "severity": "High",
                    "cvss": 7.4,
                    "remediation": "Serve all login/registration pages and form actions exclusively over HTTPS.",
                }))
                flagged_pw = True
                break
        if not flagged_pw:
            for block in re.findall(r"<form\b[^>]*>[\s\S]*?</form>", body, re.I):
                if not re.search(r"""<input\b[^>]*type=["']password["']""", block, re.I):
                    continue
                am = re.search(r"""<form\b[^>]*action=["'](http://[^"']+)["']""", block, re.I)
                if am:
                    findings.append(_finding({
                        "type": "Password Form Submits Over Unencrypted HTTP",
                        "url": self.base_url,
                        "confidence": "Confirmed",
                        "cwe": "CWE-319",
                        "owasp": "A07:2025",
                        "description": f"Password form submits credentials to {am.group(1)} over cleartext HTTP.",
                        "severity": "High",
                        "cvss": 7.4,
                        "remediation": "Serve all login/registration pages and form actions exclusively over HTTPS.",
                    }))
                    break

        # 4. Outdated client JS libraries
        for lib in self._detect_libraries(body):
            if lib["outdated"]:
                findings.append(_finding({
                    "type": f"Outdated Client Library Detected ({lib['name']} {lib['version']})",
                    "url": self.base_url,
                    "confidence": "High",
                    "cwe": "CWE-1104",
                    "owasp": "A03:2025",
                    "description": f"{lib['name']} v{lib['version']} is below recommended baseline ({lib['min_safe']}). {lib['advisory']}",
                    "evidence": f"Detected {lib['name']} {lib['version']} in HTML source.",
                    "severity": "High" if lib["name"] == "AngularJS" else "Medium",
                    "cvss": 6.5 if lib["name"] == "AngularJS" else 5.3,
                    "remediation": f"Upgrade {lib['name']} to >= {lib['min_safe']} (or migrate off EOL library).",
                }))

        # 5. Source maps & masked secret scanning across homepage + up to 4 crawled pages + up to 6 JS bundles
        combined = body
        extra_pages = [u for u in self._crawled_urls if self._is_same_host(u) and u.rstrip("/") != self.base_url.rstrip("/")][:4]
        for purl in extra_pages:
            pr = self._req(purl, timeout=3.0)
            pbody = pr.get("body") or ""
            if pbody and "text/html" in str((pr.get("headers") or {}).get("content-type", "")).lower():
                combined += "\n" + pbody

        js_urls: list[str] = []
        for jm in re.finditer(r"""<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']""", combined, re.I):
            if len(js_urls) >= 6:
                break
            abs_js = urllib.parse.urljoin(self.base_url, jm.group(1))
            if self._is_same_host(abs_js) and abs_js not in js_urls:
                js_urls.append(abs_js)

        source_maps = 0
        js_combined = ""
        for js_url in js_urls:
            jr = self._req(js_url, timeout=3.0)
            jbody = jr.get("body") or ""
            if not jbody:
                continue
            combined += "\n" + jbody
            js_combined += "\n" + jbody
            mm = re.search(r"//# sourceMappingURL=([^\s]+\.map)", jbody, re.I)
            if mm:
                map_url = urllib.parse.urljoin(js_url, mm.group(1))
                if self._is_same_host(map_url):
                    mr = self._req(map_url, timeout=2.5)
                    if mr.get("status") == 200 and '"mappings"' in (mr.get("body") or ""):
                        source_maps += 1
        if source_maps > 0:
            findings.append(_finding({
                "type": "Public JavaScript Source Maps Exposed",
                "url": self.base_url,
                "confidence": "Confirmed",
                "cwe": "CWE-540",
                "owasp": "A02:2025",
                "description": f"{source_maps} production JS source map (.js.map) file(s) are publicly downloadable.",
                "severity": "Low",
                "cvss": 3.1,
                "remediation": "Exclude .map files from public production deployments.",
            }))

        # DOM XSS risky source + sink pairing review
        inline_scripts = "\n".join(re.findall(r"<script(?![^>]*src=)[^>]*>([\s\S]*?)</script>", body, re.I))
        dom_source = inline_scripts + "\n" + js_combined
        dom_sinks = re.findall(r"\b(innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|\beval\s*\(|new\s+Function\s*\()", dom_source)
        dom_sources = re.findall(r"\b(location\.search|location\.hash|location\.href|document\.URL|window\.name|document\.referrer)\b", dom_source)
        if dom_sinks and dom_sources:
            findings.append(_finding({
                "type": "Potential DOM XSS Source-to-Sink Pattern",
                "url": self.base_url,
                "confidence": "Medium",
                "cwe": "CWE-79",
                "owasp": "A05:2025",
                "description": "Client-side code combines untrusted browser sources with dangerous DOM/code execution sinks.",
                "evidence": f"Sources: {', '.join(sorted(set(dom_sources))[:3])} | Sinks: {', '.join(sorted(set(s.strip() for s in dom_sinks))[:3])}",
                "severity": "Medium",
                "cvss": 5.4,
                "remediation": "Use textContent/safe templating instead of innerHTML/document.write/eval, or sanitize with DOMPurify.",
            }))

        # Reverse tabnabbing (target=_blank missing rel=noopener)
        blank_links = re.findall(r"""<a\b[^>]*target=["']_blank["'][^>]*>""", body, re.I)
        unsafe_blank = [a for a in blank_links if not re.search(r"""rel=["'][^"']*(?:noopener|noreferrer)""", a, re.I)]
        if unsafe_blank:
            findings.append(_finding({
                "type": "External Links Using target='_blank' Without rel='noopener'",
                "url": self.base_url,
                "confidence": "Confirmed",
                "cwe": "CWE-1022",
                "owasp": "A02:2025",
                "description": f"{len(unsafe_blank)} link(s) open a new tab without rel='noopener noreferrer'.",
                "severity": "Low",
                "cvss": 2.4,
                "remediation": 'Add rel="noopener noreferrer" to all links with target="_blank".',
            }))

        # HTML comment debug / credential hint disclosure
        comments = re.findall(r"<!--([\s\S]*?)-->", body)
        sensitive_comments = [
            c.strip()[:90] for c in comments
            if re.search(r"\b(TODO|FIXME|HACK|DEBUG|PASSWORD|SECRET|API_KEY|/etc/|C:\\\\|staging\.|internal)\b", c, re.I)
        ]
        if sensitive_comments:
            findings.append(_finding({
                "type": "Potentially Sensitive HTML Comments Detected",
                "url": self.base_url,
                "confidence": "Medium",
                "cwe": "CWE-615",
                "owasp": "A02:2025",
                "description": f"{len(sensitive_comments)} HTML comment(s) contain developer debug notes, internal paths, or secret keywords.",
                "evidence": re.sub(r"\s+", " ", sensitive_comments[0])[:100],
                "severity": "Low",
                "cvss": 2.6,
                "remediation": "Strip internal developer comments and secrets from production HTML templates.",
            }))

        secret_rules = [
            ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "Critical", 9.1),
            ("Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{20,})\b"), "Critical", 9.1),
            ("GitHub Personal Access Token", re.compile(r"\b((?:ghp|github_pat)_[0-9a-zA-Z_]{20,})\b"), "Critical", 9.0),
            ("SendGrid API Key", re.compile(r"\b(SG\.[0-9A-Za-z\-_]{20,}\.[0-9A-Za-z\-_]{20,})\b"), "Critical", 9.0),
            ("Twilio Secret Key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b"), "High", 8.2),
            ("Mailgun API Key", re.compile(r"\b(key-[0-9a-zA-Z]{32})\b"), "High", 8.2),
            ("Slack API Token", re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{16,})\b"), "High", 8.2),
            ("Private Key Material", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), "Critical", 9.4),
            ("Hardcoded JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,})\b"), "Medium", 5.9),
            ("Google API Key (Review Restrictions)", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "Medium", 5.3),
        ]
        for label, rx, sev, cvss in secret_rules:
            m = rx.search(combined)
            if m:
                findings.append(_finding({
                    "type": f"Potential Client-Side Secret Exposure: {label}",
                    "url": self.base_url,
                    "confidence": "Medium" if ("Google" in label or "JWT" in label) else "High",
                    "cwe": "CWE-798",
                    "owasp": "A04:2025",
                    "description": f"{label} pattern detected in public client-side response (value masked).",
                    "evidence": f"Matched masked token: {mask_secret(m.group(1))}",
                    "severity": sev,
                    "cvss": cvss,
                    "remediation": "Revoke and rotate the credential immediately; keep private secrets server-side.",
                }))

        # 6. Stack trace / unhandled exception disclosure (A10:2025)
        exc_patterns = [
            ("Python traceback", re.compile(r"traceback \(most recent call last\)", re.I)),
            ("Java stack trace", re.compile(r"exception in thread|java\.lang\.[a-z]+exception", re.I)),
            ("Node.js stack trace", re.compile(r"(?:at (?:Object\.<anonymous>|Module\._compile|processTicksAndRejections)|(?:TypeError|ReferenceError|SyntaxError|RangeError|Error):[^\n]{0,120}\n\s+at\s+\S+\s+\([^)]+:\d+:\d+\))", re.I)),
            ("PHP fatal/warning error", re.compile(r"(?:fatal error|parse error|warning):\s+.* on line \d+", re.I)),
            (".NET exception trace", re.compile(r"system\.[a-z.]+exception:|server error in '/' application", re.I)),
            ("Uncaught exception", re.compile(r"uncaught exception|stack trace:", re.I)),
        ]
        for label, rx in exc_patterns:
            if rx.search(combined):
                findings.append(_finding({
                    "type": f"Unhandled Exception / Stack Trace Exposure ({label})",
                    "url": self.base_url,
                    "confidence": "Confirmed",
                    "cwe": "CWE-209",
                    "owasp": "A10:2025",
                    "description": f"Application response discloses internal exception details ({label}).",
                    "severity": "High",
                    "cvss": 6.5,
                    "remediation": "Disable debug mode in production and return generic error pages.",
                }))
                break

        return {
            "findings": findings,
            "checked": 1 + len(extra_pages) + len(js_urls),
            "sri_missing": sri_missing,
            "source_maps_exposed": source_maps,
        }

    @staticmethod
    def _query_dns_txt(name: str, rtype: str = "TXT") -> tuple[list[str], bool]:
        """Best-effort DNS lookup using dig (or nslookup fallback) with zero false positives when unavailable."""
        dig_bin = shutil.which("dig")
        if dig_bin:
            try:
                res = subprocess.run(
                    [dig_bin, "+short", "+time=2", "+tries=1", rtype, name],
                    capture_output=True,
                    text=True,
                    timeout=4,
                )
                if res.returncode == 0:
                    lines = [ln.strip().strip('"') for ln in res.stdout.splitlines() if ln.strip()]
                    return lines, True
            except Exception:
                return [], False

        nslookup_bin = shutil.which("nslookup")
        if nslookup_bin:
            try:
                res = subprocess.run(
                    [nslookup_bin, f"-type={rtype}", name],
                    capture_output=True,
                    text=True,
                    timeout=4,
                )
                if res.returncode == 0:
                    out = res.stdout
                    if rtype.upper() == "TXT":
                        matches = re.findall(r'"([^"]+)"', out)
                        return matches, True
                    if rtype.upper() == "MX":
                        matches = re.findall(r"mail exchanger\s*=\s*(.+)", out, re.I)
                        return [m.strip() for m in matches], True
                    if rtype.upper() == "CAA":
                        matches = [ln.strip() for ln in out.splitlines() if "issue" in ln.lower()]
                        return matches, True
            except Exception:
                return [], False
        return [], False

    def check_dns_security(self) -> dict[str, Any]:
        base = self._base_domain()
        info: dict[str, Any] = {"spf": None, "dmarc": None, "caa": [], "mx_count": 0}
        findings: list[dict[str, Any]] = []
        if not base:
            return {"info": info, "findings": findings, "skipped": True}

        mx_lines, mx_ok = self._query_dns_txt(base, "MX")
        if mx_ok:
            info["mx_count"] = len(mx_lines)

        txt_lines, txt_ok = self._query_dns_txt(base, "TXT")
        if txt_ok:
            info["spf"] = next((t for t in txt_lines if t.lower().startswith("v=spf1")), None)
            if not info["spf"] and info["mx_count"] > 0:
                findings.append(_finding({
                    "type": "Missing SPF DNS Record",
                    "confidence": "Confirmed",
                    "cwe": "CWE-290",
                    "owasp": "A02:2025",
                    "description": f"Domain {base} has MX records without an SPF TXT record.",
                    "severity": "Low",
                    "cvss": 3.1,
                    "remediation": "Publish a valid v=spf1 TXT record ending with -all or ~all.",
                }))
            elif info["spf"] and re.search(r"\+all\b", info["spf"], re.I):
                findings.append(_finding({
                    "type": "Overly Permissive SPF Record (+all)",
                    "confidence": "Confirmed",
                    "cwe": "CWE-290",
                    "owasp": "A02:2025",
                    "description": f"SPF record allows any sender (+all): {info['spf'][:120]}",
                    "severity": "Medium",
                    "cvss": 5.3,
                    "remediation": "Replace +all with -all or ~all.",
                }))

        dmarc_lines, dmarc_ok = self._query_dns_txt(f"_dmarc.{base}", "TXT")
        if dmarc_ok:
            info["dmarc"] = next((t for t in dmarc_lines if t.lower().startswith("v=dmarc1")), None)
            if not info["dmarc"] and info["mx_count"] > 0:
                findings.append(_finding({
                    "type": "Missing DMARC DNS Record",
                    "confidence": "Confirmed",
                    "cwe": "CWE-290",
                    "owasp": "A02:2025",
                    "description": f"No _dmarc.{base} TXT record found.",
                    "severity": "Low",
                    "cvss": 3.1,
                    "remediation": "Publish a _dmarc TXT record (e.g., v=DMARC1; p=quarantine).",
                }))
            elif info["dmarc"] and re.search(r"\bp=none\b", info["dmarc"], re.I):
                findings.append(_finding({
                    "type": "DMARC Policy Set to Monitoring Only (p=none)",
                    "confidence": "Confirmed",
                    "cwe": "CWE-290",
                    "owasp": "A02:2025",
                    "description": f"DMARC record does not enforce quarantine/reject: {info['dmarc'][:120]}",
                    "severity": "Low",
                    "cvss": 2.6,
                    "remediation": "Progress DMARC policy from p=none to p=quarantine or p=reject.",
                }))

        caa_lines, caa_ok = self._query_dns_txt(base, "CAA")
        if caa_ok:
            info["caa"] = caa_lines
            if not caa_lines:
                findings.append(_finding({
                    "type": "Missing DNS CAA Record",
                    "confidence": "High",
                    "cwe": "CWE-295",
                    "owasp": "A04:2025",
                    "description": f"Domain {base} has no CAA records restricting Certificate Authorities.",
                    "severity": "Low",
                    "cvss": 2.0,
                    "remediation": 'Publish DNS CAA records (e.g., 0 issue "letsencrypt.org").',
                }))

        return {"info": info, "findings": findings, "skipped": not (mx_ok or txt_ok or dmarc_ok or caa_ok)}

    def discover_api_endpoints(self) -> dict[str, Any]:
        baseline = self._get_soft404_baseline()
        found: list[dict[str, Any]] = []

        def _check(pat: str) -> dict[str, Any] | None:
            url = f"{self.base_url}{pat}"
            resp = self._req(url, timeout=3.0)
            status = resp.get("status", 0)
            if status not in (200, 201, 401, 403):
                return None
            body = resp.get("body") or ""
            ct = str((resp.get("headers") or {}).get("content-type", "")).lower()
            if status == 200 and (self._is_soft404_match(resp, baseline) or ("text/html" in ct and "swagger" not in pat.lower())):
                return None

            verified_sensitive = False
            note = "Accessible API endpoint"
            if status in (401, 403):
                note = "Protected endpoint"
            elif pat in ("/swagger.json", "/openapi.json", "/v3/api-docs") and status == 200:
                if re.search(r'"(?:openapi|swagger|paths)"', body):
                    note = "Confirmed OpenAPI/Swagger specification exposed"
                    verified_sensitive = True
                else:
                    return None
            elif pat == "/actuator/env" and status == 200:
                if "propertySources" in body or '"activeProfiles"' in body:
                    note = "Confirmed Spring Actuator environment exposed"
                    verified_sensitive = True
                else:
                    return None
            elif pat == "/actuator/beans" and status == 200:
                if "contexts" in body and "beans" in body:
                    note = "Confirmed Spring Actuator beans exposed"
                    verified_sensitive = True
                else:
                    return None
            elif pat == "/wp-json/wp/v2/users" and status == 200:
                if body.strip().startswith("[") and '"slug"' in body:
                    note = "Confirmed WordPress user enumeration via REST API"
                    verified_sensitive = True
                else:
                    return None
            elif "swagger" in pat or "api-docs" in pat:
                note = "Public API documentation exposed"

            return {
                "endpoint": pat,
                "url": url,
                "status": status,
                "note": note,
                "sensitive": verified_sensitive,
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for item in pool.map(_check, API_PATTERNS):
                if item:
                    found.append(item)

        return {"found": found, "checked": len(API_PATTERNS)}

    def check_owasp(self, all_results: dict[str, Any]) -> dict[str, Any]:
        def _f(key: str) -> list[dict[str, Any]]:
            return (all_results.get(key) or {}).get("findings") or []

        headers_f = _f("headers")
        exposure_f = _f("exposure")
        dns_f = _f("dns")
        ssl_f = _f("ssl")
        xss_f = _f("xss")
        sqli_f = _f("sqli")
        lfi_f = _f("lfi")
        idor_f = _f("idor")
        csrf_f = _f("csrf")
        redir_f = _f("open_redirect")
        dirs_found = (all_results.get("dirs") or {}).get("found") or []
        api_found = (all_results.get("api") or {}).get("found") or []
        is_https = self.base_url.startswith("https")

        crit_dirs = [d for d in dirs_found if d.get("critical")]
        dir_lists = [d for d in dirs_found if d.get("directory_listing")]
        err_dirs = [d for d in dirs_found if (d.get("status") or 0) >= 500]
        a01_items = idor_f + csrf_f + lfi_f + redir_f + [f for f in headers_f if f.get("owasp") == "A01:2025"]
        a02_items = [f for f in headers_f if f.get("owasp") == "A02:2025"] + [f for f in dns_f if f.get("owasp") == "A02:2025"]
        a03_items = [f for f in exposure_f if f.get("owasp") == "A03:2025"]
        a04_items = ssl_f + [f for f in exposure_f if f.get("owasp") == "A04:2025"] + [f for f in headers_f if f.get("owasp") == "A04:2025"]
        a05_items = xss_f + sqli_f
        a07_items = [f for f in headers_f if f.get("owasp") == "A07:2025"] + [f for f in exposure_f if f.get("owasp") == "A07:2025"]
        a10_items = [f for f in exposure_f if f.get("owasp") == "A10:2025"]

        def _row(cat: str, items: list[dict[str, Any]], ok_msg: str, fail_prefix: str, checks: list[str], extra_sev: str | None = None, extra_cvss: float | None = None) -> dict[str, Any]:
            if extra_sev and extra_cvss is not None:
                return {"category": cat, "status": fail_prefix, "severity": extra_sev, "cvss": extra_cvss, "checks": checks}
            if items:
                order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
                top = max(items, key=lambda x: (order.get(x.get("severity", "Low"), 0), float(x.get("cvss") or 0)))
                return {
                    "category": cat,
                    "status": f"{fail_prefix}: {len(items)} finding(s) (top: {top.get('type', 'Issue')})",
                    "severity": top.get("severity", "Medium"),
                    "cvss": top.get("cvss", 5.0),
                    "checks": checks,
                }
            return {"category": cat, "status": ok_msg, "severity": "Low", "cvss": 0.0, "checks": checks}

        findings = [
            _row("A01:2025 — Broken Access Control", a01_items, "No obvious access control bypasses detected", "Access control issues observed", ["IDOR", "CSRF", "LFI", "Open Redirect", "CORS"]),
            _row("A02:2025 — Security Misconfiguration", a02_items, "Security headers and configurations look solid", "Misconfigurations found", ["CSP", "Headers", "HTTP Methods", "Sensitive Paths"], "Critical" if crit_dirs else None, 9.1 if crit_dirs else None),
            _row("A03:2025 — Software Supply Chain Failures", a03_items, "No outdated client libraries or missing SRI detected", "Supply chain concerns detected", ["SRI", "Client Libraries"]),
            _row("A04:2025 — Cryptographic Failures", a04_items, "HTTPS/TLS and transport posture passed checks" if is_https else "Target served over unencrypted HTTP", "Cryptographic/transport issues found", ["TLS/SSL", "HSTS", "Mixed Content", "Secrets"]),
            _row("A05:2025 — Injection", a05_items, "No unencoded reflection or SQL error leakage detected", "Injection risks detected", ["Reflected XSS", "SQLi Error Leakage"]),
            {"category": "A06:2025 — Insecure Design", "status": "Manual architecture & threat-model review recommended", "severity": "Info", "cvss": 0.0, "checks": ["API Surface", "Business Logic"]},
            _row("A07:2025 — Authentication Failures", a07_items, "Cookie flags and authentication form transport look sound", "Authentication hygiene issues found", ["Cookie Flags", "Session Security", "Password Forms"]),
            {"category": "A08:2025 — Software or Data Integrity Failures", "status": f"{len([f for f in a03_items if 'SRI' in f.get('type', '')])} SRI issue(s) noted" if any("SRI" in f.get("type", "") for f in a03_items) else "SRI and asset integrity checks passed", "severity": "Medium" if any("SRI" in f.get("type", "") for f in a03_items) else "Low", "cvss": 4.8 if any("SRI" in f.get("type", "") for f in a03_items) else 0.0, "checks": ["SRI", "API Endpoints"]},
            {"category": "A09:2025 — Security Logging & Alerting Failures", "status": f"{len(err_dirs)} HTTP 5xx path(s) observed; verify server alerting" if err_dirs else "No verbose error logs exposed publicly", "severity": "Medium" if err_dirs else "Low", "cvss": 4.0 if err_dirs else 0.0, "checks": ["Exposed Logs", "HTTP 5xx Paths"]},
            _row("A10:2025 — Mishandling of Exceptional Conditions", a10_items, "No unhandled stack traces or exception leaks detected", "Exception handling leaks detected", ["Stack Traces", "Debug Errors"]),
        ]
        if crit_dirs:
            findings[1]["status"] = f"Exposed sensitive file(s): {', '.join(d['path'] for d in crit_dirs[:4])}"
        elif dir_lists and findings[1]["severity"] in ("Low", "Info"):
            findings[1]["severity"] = "Medium"
            findings[1]["cvss"] = 5.3
            findings[1]["status"] = f"Directory listing enabled on {len(dir_lists)} path(s)"
        if api_found and findings[5]["severity"] == "Info":
            findings[5]["status"] = f"{len(api_found)} API endpoint(s) discovered — review authorization & rate limits"
        return {"findings": findings}

    def analyze_vulnerabilities(self, all_results: dict[str, Any]) -> dict[str, Any]:
        order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
        conf_order = {"Confirmed": 4, "High": 3, "Medium": 2, "Low": 1}
        collected: list[dict[str, Any]] = []

        for key in ("xss", "sqli", "lfi", "idor", "headers", "ssl", "csrf", "open_redirect", "exposure", "dns"):
            section = all_results.get(key) or {}
            collected.extend(section.get("findings") or [])

        dirs_found = (all_results.get("dirs") or {}).get("found") or []
        for d in dirs_found:
            if d.get("critical"):
                collected.append(_finding({
                    "type": f"Exposed Sensitive Resource ({d['path']})",
                    "url": d.get("url"),
                    "confidence": "Confirmed",
                    "cwe": "CWE-538",
                    "owasp": "A02:2025",
                    "description": d.get("note") or f"Sensitive path '/{d['path']}' is publicly accessible.",
                    "evidence": f"HTTP {d.get('status')} ({d.get('size', 0)} bytes)",
                    "severity": "Critical",
                    "cvss": 9.1,
                    "remediation": "Remove sensitive files from the web root or block public access immediately, and rotate any exposed credentials.",
                }))
            elif d.get("directory_listing"):
                collected.append(_finding({
                    "type": f"Directory Listing Enabled ({d['path']})",
                    "url": d.get("url"),
                    "confidence": "Confirmed",
                    "cwe": "CWE-548",
                    "owasp": "A02:2025",
                    "description": f"Web server lists directory contents at '/{d['path']}'.",
                    "severity": "Medium",
                    "cvss": 5.3,
                    "remediation": "Disable autoindex/directory listing in web server configuration.",
                }))

        # Promote verified sensitive API exposures (Actuator, OpenAPI, WP user enum)
        for api_item in (all_results.get("api") or {}).get("found") or []:
            if not api_item.get("sensitive"):
                continue
            ep = str(api_item.get("endpoint", ""))
            is_crit = "/actuator/env" in ep or "/actuator/beans" in ep
            collected.append(_finding({
                "type": f"Exposed Sensitive API Endpoint ({ep})",
                "url": api_item.get("url"),
                "confidence": "Confirmed",
                "cwe": "CWE-200",
                "owasp": "A02:2025",
                "description": api_item.get("note") or f"Sensitive API endpoint '{ep}' is publicly accessible.",
                "severity": "Critical" if is_crit else "Medium",
                "cvss": 9.1 if is_crit else 5.3,
                "remediation": "Require authentication/authorization and restrict internal management or diagnostic endpoints from public access.",
            }))

        # Promote exposed high-risk network services / databases discovered during port scan
        high_risk_ports = {
            21: ("FTP", "High", 7.5, "CWE-319", "Disable plaintext FTP and migrate to SFTP/FTPS."),
            23: ("Telnet", "Critical", 9.0, "CWE-319", "Disable Telnet immediately and use SSH instead."),
            445: ("SMB", "High", 8.1, "CWE-284", "Restrict SMB (port 445) strictly to internal private networks."),
            3306: ("MySQL", "High", 8.6, "CWE-284", "Bind MySQL to localhost/private subnet and firewall port 3306."),
            3389: ("RDP", "High", 8.1, "CWE-284", "Place RDP behind a VPN/Zero-Trust gateway with MFA."),
            5432: ("PostgreSQL", "High", 8.6, "CWE-284", "Bind PostgreSQL to private interfaces and restrict port 5432."),
            5900: ("VNC", "High", 8.0, "CWE-319", "Disable public VNC exposure and tunnel access over SSH/VPN."),
            6379: ("Redis", "Critical", 9.8, "CWE-306", "Bind Redis to localhost/private network and enforce ACL authentication."),
            9200: ("Elasticsearch", "Critical", 9.1, "CWE-306", "Enable authentication/TLS and block external access to port 9200."),
            27017: ("MongoDB", "Critical", 9.1, "CWE-306", "Enable authentication and restrict MongoDB to internal networks."),
        }
        services = all_results.get("services") or {}
        for port_num in (all_results.get("ports") or {}).get("open") or []:
            meta = high_risk_ports.get(int(port_num))
            if not meta:
                continue
            svc_name, sev, cvss, cwe, rem = meta
            banner = str((services.get(str(port_num)) or {}).get("banner") or "").strip()
            collected.append(_finding({
                "type": f"Exposed High-Risk Service Port: {svc_name} ({port_num}/tcp)",
                "url": f"{self.hostname}:{port_num}",
                "confidence": "Confirmed",
                "cwe": cwe,
                "owasp": "A02:2025",
                "description": f"{svc_name} port {port_num}/tcp is reachable on {self.hostname}.",
                "evidence": f"Banner: {banner[:100]}" if banner else f"TCP port {port_num} accepted connection.",
                "severity": sev,
                "cvss": cvss,
                "remediation": rem,
            }))

        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str]] = set()
        for item in collected:
            sig = (
                str(item.get("type", "")),
                str(item.get("header", "")),
                str(item.get("url", "")),
                str(item.get("parameter", "")),
            )
            if sig in seen:
                continue
            seen.add(sig)
            deduped.append(item)

        deduped.sort(
            key=lambda v: (
                -order.get(v.get("severity", "Info"), 0),
                -float(v.get("cvss") or 0),
                -conf_order.get(v.get("confidence", "Low"), 0),
            )
        )

        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        weights = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1, "Info": 0}
        score = 0
        for v in deduped:
            sev = v.get("severity", "Info")
            if sev not in counts:
                sev = "Info"
            counts[sev] += 1
            score += weights[sev]

        if counts["Critical"] > 0 or score >= 31:
            overall = "Critical"
        elif counts["High"] > 0 or score >= 16:
            overall = "High"
        elif counts["Medium"] > 0 or score >= 6:
            overall = "Medium"
        else:
            overall = "Low"

        return {
            "vulnerabilities": deduped,
            "severity_counts": counts,
            "risk_score": score,
            "overall_risk": overall,
            "total_findings": len(deduped),
        }

    def run_full_assessment(self, emit: Callable[[str, str], None] | None = None) -> dict[str, Any]:
        def log(msg: str, phase: str = "init") -> None:
            if emit:
                emit(msg, phase)

        log("Initializing Python Security Assessment Engine...", "init")
        log(f"Target: {self.target}", "init")
        results: dict[str, Any] = {}

        log("PHASE 1: Reconnaissance Started", "recon")
        log("Running web technology detection...", "recon")
        results["tech"] = self.detect_technologies()
        log("Technology detection complete.", "recon")

        log("Running web crawler/spider...", "recon")
        results["crawl"] = self.crawl()
        log(f"Crawler found {len(results['crawl']['links'])} links and {len(results['crawl']['forms'])} forms.", "recon")

        log("Running subdomain discovery...", "recon")
        results["subdomains"] = self.discover_subdomains()
        log(f"Found {len(results['subdomains']['found'])} subdomains.", "recon")

        log("Running path discovery with soft-404 filtering...", "recon")
        results["dirs"] = self.fuzz_directories(self.wordlist)
        log(f"Path discovery complete. {len(results['dirs']['found'])} paths found.", "recon")

        if self.scan_type != "recon":
            log("PHASE 2: Enumeration Started", "enum")
            log("Checking common service ports...", "enum")
            results["ports"] = self.scan_ports()
            log(f"Port check complete. {len(results['ports']['open'])} open ports found.", "enum")

            log("Running service enumeration & banner inspection...", "enum")
            results["services"] = self.enumerate_services(results["ports"]["open"])
            log("Service enumeration complete.", "enum")

            log("Running OS hinting...", "enum")
            results["os"] = self.detect_os()
            log("OS detection complete.", "enum")

            log("PHASE 3: Security Audit Started", "vuln")
            log("Checking output encoding (baseline XSS reflection audit)...", "vuln")
            results["xss"] = self.test_xss()
            log(f"Output encoding check complete. {len(results['xss']['findings'])} findings.", "vuln")

            log("Checking verbose database error leakage...", "vuln")
            results["sqli"] = self.test_sqli()
            log(f"Database error check complete. {len(results['sqli']['findings'])} findings.", "vuln")

            log("Reviewing file/path parameters...", "vuln")
            results["lfi"] = self.test_lfi()
            log(f"Path parameter review complete. {len(results['lfi']['findings'])} findings.", "vuln")

            log("Reviewing object reference parameters...", "vuln")
            results["idor"] = self.test_idor()
            log(f"Object reference review complete. {len(results['idor']['findings'])} findings.", "vuln")

            log("Checking POST forms for anti-CSRF tokens...", "vuln")
            results["csrf"] = self.check_csrf()
            log(f"CSRF audit complete. {len(results['csrf']['findings'])} findings.", "vuln")

            log("Checking redirect parameter handling...", "vuln")
            results["open_redirect"] = self.check_open_redirect()
            log(f"Redirect audit complete. {len(results['open_redirect']['findings'])} findings.", "vuln")

            log("Running deep security header, CSP, CORS & cookie audit...", "vuln")
            results["headers"] = self.check_headers()
            log(f"Header & cookie audit complete. {len(results['headers']['findings'])} findings.", "vuln")

            log("Inspecting TLS/SSL certificate & protocol...", "vuln")
            results["ssl"] = self.check_ssl()
            log("TLS/SSL audit complete.", "vuln")

            log("Auditing client-side exposure (SRI, mixed content, libraries, secrets, stack traces)...", "vuln")
            results["exposure"] = self.check_client_exposure()
            log(f"Client-side exposure audit complete. {len(results['exposure']['findings'])} findings.", "vuln")

            log("Checking DNS & email security records (SPF, DMARC, CAA)...", "vuln")
            results["dns"] = self.check_dns_security()
            log(f"DNS security check complete. {len(results['dns']['findings'])} findings.", "vuln")

            log("Discovering API endpoints...", "vuln")
            results["api"] = self.discover_api_endpoints()
            log(f"API discovery complete. {len(results['api']['found'])} endpoints found.", "vuln")

            log("Mapping findings to OWASP Top 10 (2025)...", "vuln")
            results["owasp"] = self.check_owasp(results)
            log("OWASP Top 10 (2025) mapping complete.", "vuln")
        else:
            results["ports"] = {"host": self.hostname, "ip": self.hostname, "open": [], "closed": [], "total_scanned": 0}
            results["services"] = {}
            results["os"] = {"os": "Skipped (Recon only)", "confidence": "N/A", "hints": []}
            results["xss"] = {"findings": []}
            results["sqli"] = {"findings": []}
            results["lfi"] = {"findings": [], "targets_tested": 0, "total_found": 0}
            results["idor"] = {"findings": []}
            results["csrf"] = {"findings": [], "forms_checked": 0}
            results["open_redirect"] = {"findings": []}
            results["headers"] = {"findings": []}
            results["ssl"] = {"info": {}, "findings": []}
            results["exposure"] = {"findings": [], "checked": 0}
            results["dns"] = {"info": {}, "findings": [], "skipped": True}
            results["api"] = {"found": [], "checked": 0}
            results["owasp"] = {"findings": []}

        log("PHASE 4: Vulnerability Analysis Started", "analysis")
        results["analysis"] = self.analyze_vulnerabilities(results)
        log("Severity classification & CVSS scoring complete.", "analysis")
        log("Remediation priorities generated.", "analysis")
        return results


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="Streaming JSONL worker for Advanced VAPT Scanner.")
    parser.add_argument("--target", required=True)
    parser.add_argument("--scan-type", default="full", choices=("full", "recon", "vuln", "quick"))
    parser.add_argument("--wordlist", default="")
    args = parser.parse_args()

    try:
        info = validate_target_url(args.target)
    except ValueError as exc:
        print(json.dumps({"event": "error", "message": str(exc)}), flush=True)
        return 1

    scanner = VAPTScanner(info["normalized_target"], args.scan_type, args.wordlist)

    def emit(message: str, phase: str) -> None:
        print(json.dumps({"event": "log", "message": message, "phase": phase}), flush=True)

    try:
        results = scanner.run_full_assessment(emit=emit)
        print(json.dumps({"event": "result", "results": results}), flush=True)
        return 0
    except Exception as exc:
        print(json.dumps({"event": "error", "message": str(exc)}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
