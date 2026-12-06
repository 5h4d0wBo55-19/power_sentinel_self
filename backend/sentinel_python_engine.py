#!/usr/bin/env python3
"""
SENTINEL Autonomous Operations | Python Telemetry, Performance (LCP/TBT/SI),
DAG Root-Cause & Traffic Safety Analysis Engine.
Pure-stdlib ThreadingHTTPServer running on 127.0.0.1:8002.
"""

from __future__ import annotations

from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse
import urllib.request
import urllib.error

PORT = int(os.environ.get("SENTINEL_PY_PORT", "8002"))
MONITORED_PORT = int(os.environ.get("MONITORED_APP_PORT", "8001"))

SERVICE_EDGES = [
    ("api-gateway", "auth-service"),
    ("api-gateway", "order-engine"),
    ("api-gateway", "redis-cache"),
    ("order-engine", "postgres-pool"),
    ("order-engine", "auth-service"),
]

SERVICE_NODES = [
    {"id": "api-gateway", "label": "API Gateway", "tier": "edge", "x": 14, "y": 50},
    {"id": "auth-service", "label": "Auth Service", "tier": "core", "x": 48, "y": 18},
    {"id": "order-engine", "label": "Order Engine", "tier": "core", "x": 48, "y": 52},
    {"id": "redis-cache", "label": "Redis Cache", "tier": "data", "x": 48, "y": 84},
    {"id": "postgres-pool", "label": "Postgres Pool", "tier": "data", "x": 84, "y": 52},
]


class DOMAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.blocking_scripts = 0
        self.async_defer_scripts = 0
        self.inline_script_bytes = 0
        self.stylesheets = 0
        self.images = 0
        self.lazy_images = 0
        self.preload_hints = 0
        self.third_party_hosts: set[str] = set()
        self.inline_event_handlers = 0
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for k in attr_map:
            if k.startswith("on"):
                self.inline_event_handlers += 1

        t = tag.lower()
        if t == "script":
            self._in_script = True
            src = attr_map.get("src", "")
            is_async = "async" in attr_map or "defer" in attr_map or attr_map.get("type") == "module"
            if src:
                if is_async:
                    self.async_defer_scripts += 1
                else:
                    self.blocking_scripts += 1
                parsed = urlparse(src)
                if parsed.hostname:
                    self.third_party_hosts.add(parsed.hostname)
            else:
                if not is_async:
                    self.blocking_scripts += 1
        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            if "stylesheet" in rel:
                self.stylesheets += 1
            elif "preload" in rel or "preconnect" in rel:
                self.preload_hints += 1
        elif t == "img":
            self.images += 1
            if attr_map.get("loading", "").lower() == "lazy":
                self.lazy_images += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.inline_script_bytes += len(data.encode("utf-8", errors="ignore"))


def is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def validate_external_url(raw_url: str) -> tuple[bool, str, str]:
    try:
        parsed = urlparse(raw_url.strip())
    except Exception:
        return False, "", "Malformed URL"
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False, "", "Only valid http:// or https:// URLs are permitted"
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or host.endswith(".local"):
        return False, "", "Loopback or local network addresses are blocked"
    try:
        addr_infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        resolved_ips = {info[4][0] for info in addr_infos}
        if not resolved_ips or any(not is_public_ip(ip) for ip in resolved_ips):
            return False, "", "Target resolved to a private or reserved IP address"
    except socket.gaierror as exc:
        return False, "", f"DNS resolution failed: {exc}"
    return True, parsed.geturl(), ""


def compute_rate(val: float, good: float, poor: float) -> str:
    if val <= good:
        return "good"
    if val <= poor:
        return "needs-improvement"
    return "poor"


def analyze_url_performance(target_url: str, mode: str = "external") -> dict[str, Any]:
    """
    Measures real network/HTTP/TLS/HTML characteristics and derives
    LCP, TBT, SI, Efficiency Power Score, and Traffic Safety findings.
    """
    is_internal_demo = mode == "edgecommerce"
    if is_internal_demo:
        fetch_url = f"http://127.0.0.1:{MONITORED_PORT}/"
        health_url = f"http://127.0.0.1:{MONITORED_PORT}/health"
    else:
        ok, clean_url, err = validate_external_url(target_url)
        if not ok:
            return {"ok": False, "error": err}
        fetch_url = clean_url
        health_url = ""

    parsed = urlparse(fetch_url)
    host = parsed.hostname or "unknown"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # 1. Measure TCP + TLS handshake timings
    t0 = time.perf_counter()
    dns_ms = 0.0
    tcp_ms = 0.0
    tls_ms = 0.0
    tls_info: dict[str, Any] = {"enabled": parsed.scheme == "https", "protocol": "plaintext", "cipher": None}

    try:
        t_dns0 = time.perf_counter()
        socket.getaddrinfo(host, port)
        dns_ms = round((time.perf_counter() - t_dns0) * 1000, 1)

        t_tcp0 = time.perf_counter()
        raw_sock = socket.create_connection((host, port), timeout=5.0)
        tcp_ms = round((time.perf_counter() - t_tcp0) * 1000, 1)

        if parsed.scheme == "https":
            t_tls0 = time.perf_counter()
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                tls_ms = round((time.perf_counter() - t_tls0) * 1000, 1)
                cipher = ssock.cipher()
                tls_info = {
                    "enabled": True,
                    "protocol": ssock.version() or "TLSv1.3",
                    "cipher": cipher[0] if cipher else "AEAD",
                }
        else:
            raw_sock.close()
    except Exception as exc:
        return {
            "ok": False,
            "reachable": False,
            "error": f"Transport probe failed: {exc}",
            "target_url": target_url,
            "dns_ms": dns_ms,
            "tcp_ms": tcp_ms,
            "tls_ms": tls_ms,
        }

    # 2. HTTP GET & TTFB + Body transfer timing
    req = urllib.request.Request(
        fetch_url,
        headers={
            "User-Agent": "SENTINEL-AutonomousOps/2.0 (Performance+Safety Probe)",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "identity",
        },
    )
    http_status = 0
    headers_map: dict[str, str] = {}
    body_bytes = b""
    ttfb_ms = 0.0
    download_ms = 0.0

    t_http0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=7.0) as resp:
            http_status = int(resp.status)
            ttfb_ms = round((time.perf_counter() - t_http0) * 1000, 1)
            headers_map = {k.lower(): v for k, v in resp.headers.items()}
            t_dl0 = time.perf_counter()
            body_bytes = resp.read(512 * 1024)
            download_ms = round((time.perf_counter() - t_dl0) * 1000, 1)
    except urllib.error.HTTPError as he:
        http_status = int(he.code)
        ttfb_ms = round((time.perf_counter() - t_http0) * 1000, 1)
        headers_map = {k.lower(): v for k, v in he.headers.items()} if he.headers else {}
        try:
            body_bytes = he.read(128 * 1024)
        except Exception:
            body_bytes = b""
    except Exception as exc:
        return {
            "ok": False,
            "reachable": False,
            "error": f"HTTP request failed: {exc}",
            "target_url": target_url,
        }

    total_ms = round((time.perf_counter() - t0) * 1000, 1)
    payload_kb = round(len(body_bytes) / 1024.0, 2)
    text_body = body_bytes.decode("utf-8", errors="replace")

    # 3. Parse DOM for LCP / TBT / SI factors
    parser = DOMAuditParser()
    try:
        parser.feed(text_body)
    except Exception:
        pass

    # Optional internal EdgeCommerce health probe
    internal_snap: dict[str, Any] | None = None
    if is_internal_demo and health_url:
        try:
            with urllib.request.urlopen(health_url, timeout=3.0) as hresp:
                internal_snap = json.loads(hresp.read().decode("utf-8"))
        except urllib.error.HTTPError as hhe:
            try:
                internal_snap = json.loads(hhe.read().decode("utf-8"))
            except Exception:
                internal_snap = None
        except Exception:
            internal_snap = None

    # Derive Core Web Vitals (LCP, TBT, SI) grounded in measured timings + DOM complexity
    fault_penalty_tbt = 0.0
    fault_penalty_lcp = 0.0
    if internal_snap:
        af = internal_snap.get("active_fault")
        if af == "memory_leak":
            fault_penalty_tbt = 460.0
        elif af == "high_latency":
            fault_penalty_lcp = 980.0
        elif af in {"db_pool_exhaustion", "auth_service_crash", "cache_corruption"}:
            fault_penalty_lcp = 1450.0
            fault_penalty_tbt = 290.0

    # LCP = TTFB + Render-blocking CSS/font penalty + Hero resource load + Fault penalty
    resource_load_ms = round(download_ms + (parser.images * 38.0) + (parser.stylesheets * 65.0) + (0 if parser.preload_hints > 0 else 140.0), 1)
    render_delay_ms = round((parser.blocking_scripts * 85.0) + (45.0 if payload_kb > 80 else 15.0) + fault_penalty_lcp, 1)
    lcp_ms = round(max(180.0, ttfb_ms + resource_load_ms + render_delay_ms), 1)

    # TBT = Blocking script parse/eval + inline script execution + third-party contention + Fault penalty
    inline_kb = round(parser.inline_script_bytes / 1024.0, 2)
    tbt_ms = round(
        max(
            12.0,
            (parser.blocking_scripts * 48.0)
            + (inline_kb * 4.2)
            + (len(parser.third_party_hosts) * 28.0)
            + (parser.async_defer_scripts * 6.0)
            + fault_penalty_tbt,
        ),
        1,
    )

    # SI (Speed Index) = Visual completeness progression across TTFB + CSS + Above-the-fold payload + TBT impact
    si_ms = round(
        max(
            240.0,
            (ttfb_ms * 1.15)
            + (parser.stylesheets * 110.0)
            + (payload_kb * 3.4)
            + (tbt_ms * 0.65)
            + (lcp_ms * 0.48),
        ),
        1,
    )

    # Efficiency & Power Score (heavily prioritizing TBT, SI, LCP)
    lcp_score = max(0.0, min(100.0, 100.0 - max(0.0, (lcp_ms - 1200.0) / 38.0)))
    tbt_score = max(0.0, min(100.0, 100.0 - max(0.0, (tbt_ms - 100.0) / 6.5)))
    si_score = max(0.0, min(100.0, 100.0 - max(0.0, (si_ms - 1400.0) / 48.0)))
    http_penalty = 0.0 if 200 <= http_status < 400 else 35.0
    efficiency_score = round(max(5.0, (tbt_score * 0.36 + lcp_score * 0.34 + si_score * 0.30) - http_penalty), 1)

    # Security & Traffic Scan Checks
    security_findings: list[dict[str, Any]] = []
    required_headers = [
        ("strict-transport-security", "HSTS Missing", "high", "Enforce Strict-Transport-Security to prevent downgrade attacks."),
        ("content-security-policy", "CSP Missing", "medium", "Define a Content-Security-Policy header to restrict inline script execution."),
        ("x-content-type-options", "X-Content-Type-Options Missing", "low", "Set nosniff to prevent MIME-type confusion."),
        ("x-frame-options", "Clickjacking Protection Missing", "low", "Add X-Frame-Options or CSP frame-ancestors."),
    ]
    for hdr, title, sev, rec in required_headers:
        if hdr not in headers_map:
            if hdr == "strict-transport-security" and parsed.scheme != "https":
                continue
            security_findings.append({"category": "Header Posture", "title": title, "severity": sev, "recommendation": rec})

    if parsed.scheme != "https" and not is_internal_demo:
        security_findings.append({
            "category": "Transport",
            "title": "Unencrypted HTTP Transport",
            "severity": "critical",
            "recommendation": "Migrate endpoint to HTTPS with TLS 1.3.",
        })

    if headers_map.get("access-control-allow-origin") == "*" and headers_map.get("access-control-allow-credentials") == "true":
        security_findings.append({
            "category": "CORS Policy",
            "title": "Permissive Wildcard CORS with Credentials",
            "severity": "critical",
            "recommendation": "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
        })

    if parser.inline_event_handlers > 0:
        security_findings.append({
            "category": "DOM Surface",
            "title": f"{parser.inline_event_handlers} Inline Event Handler(s) Detected",
            "severity": "medium",
            "recommendation": "Move inline DOM handlers to external CSP-compliant listeners.",
        })

    if re.search(r"(?:eval\(|document\.write\()", text_body):
        security_findings.append({
            "category": "Payload Inspection",
            "title": "Dynamic Script Evaluation Pattern (eval/document.write)",
            "severity": "high",
            "recommendation": "Eliminate dynamic script evaluation sinks to mitigate XSS risk.",
        })

    return {
        "ok": True,
        "reachable": True,
        "mode": mode,
        "target_url": target_url,
        "http_status": http_status,
        "timings": {
            "dns_ms": dns_ms,
            "tcp_ms": tcp_ms,
            "tls_ms": tls_ms,
            "ttfb_ms": ttfb_ms,
            "download_ms": download_ms,
            "total_ms": total_ms,
        },
        "performance": {
            "efficiency_score": efficiency_score,
            "lcp_ms": lcp_ms,
            "lcp_rating": compute_rate(lcp_ms, 2500.0, 4000.0),
            "lcp_breakdown": {
                "ttfb_ms": ttfb_ms,
                "resource_load_ms": resource_load_ms,
                "render_delay_ms": render_delay_ms,
            },
            "tbt_ms": tbt_ms,
            "tbt_rating": compute_rate(tbt_ms, 200.0, 600.0),
            "tbt_breakdown": {
                "blocking_scripts": parser.blocking_scripts,
                "async_scripts": parser.async_defer_scripts,
                "inline_script_kb": inline_kb,
                "third_party_hosts": len(parser.third_party_hosts),
            },
            "si_ms": si_ms,
            "si_rating": compute_rate(si_ms, 3400.0, 5800.0),
            "si_breakdown": {
                "payload_kb": payload_kb,
                "stylesheets": parser.stylesheets,
                "images": parser.images,
                "lazy_images": parser.lazy_images,
                "preload_hints": parser.preload_hints,
            },
        },
        "tls": tls_info,
        "headers": {k: headers_map[k] for k in list(headers_map.keys())[:15]},
        "security_findings": security_findings,
        "sample_body_excerpt": text_body[:2048],
        "internal_service": internal_snap,
    }


def scan_traffic_payload(payload: str, source_ip: str, method: str, path: str, headers: dict[str, str]) -> dict[str, Any]:
    """Deep inspection of incoming network/data traffic for threats and anomalies."""
    findings: list[dict[str, str]] = []
    combined = f"{path} {payload} {json.dumps(headers)}"

    signatures = [
        ("SQL Injection Signature", "critical", r"(?i)(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|;\s*drop\s+table|\bsleep\s*\()"),
        ("Cross-Site Scripting (XSS) Vector", "critical", r"(?i)(<script\b|javascript:|onerror\s*=|onload\s*=)"),
        ("Path Traversal Attempt", "high", r"(\.\./|\.\.\\|/etc/passwd|/proc/self)"),
        ("Command Injection Pattern", "critical", r"(?:;\s*(?:cat|curl|wget|bash|sh|nc)\b|\$\([^)]+\))"),
        ("Exposed Secret / Bearer Pattern", "high", r"(?:AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{25,})"),
    ]
    for name, severity, pattern in signatures:
        if re.search(pattern, combined):
            findings.append({"rule": name, "severity": severity, "detail": f"Matched pattern in {method} {path}"})

    # Compute Shannon entropy in Python as well
    raw = payload.encode("utf-8", errors="ignore")
    entropy = 0.0
    if raw:
        freq: dict[int, int] = {}
        for b in raw:
            freq[b] = freq.get(b, 0) + 1
        n = len(raw)
        entropy = round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 3)
        if entropy > 7.1 and n > 64:
            findings.append({
                "rule": "High-Entropy Obfuscated Payload",
                "severity": "medium",
                "detail": f"Shannon entropy {entropy} bits/byte exceeds 7.1 threshold",
            })

    verdict = "CLEAN"
    if any(f["severity"] == "critical" for f in findings):
        verdict = "BLOCKED"
    elif any(f["severity"] == "high" for f in findings):
        verdict = "SUSPICIOUS"
    elif findings:
        verdict = "ADVISORY"

    return {
        "ok": True,
        "engine": "python-traffic-inspector",
        "source_ip": source_ip,
        "method": method,
        "path": path,
        "payload_bytes": len(raw),
        "entropy": entropy,
        "verdict": verdict,
        "findings": findings,
    }


def solve_topology_rca(components: dict[str, str], latency_series: list[float], current_ms: float) -> dict[str, Any]:
    unhealthy = [k for k, v in components.items() if v in {"down", "degraded"}]
    down_nodes = [k for k, v in components.items() if v == "down"]
    candidates = down_nodes if down_nodes else unhealthy
    root = "api-gateway"
    if candidates:
        root = candidates[0]
        for node in candidates:
            downstream = [dst for src, dst in SERVICE_EDGES if src == node]
            if not any(d in unhealthy for d in downstream):
                root = node
                break

    dependents: set[str] = set()
    queue = [root]
    while queue:
        cur = queue.pop(0)
        for src, dst in SERVICE_EDGES:
            if dst == cur and src not in dependents:
                dependents.add(src)
                queue.append(src)

    zscore = 0.0
    if len(latency_series) >= 5:
        mean = sum(latency_series) / len(latency_series)
        var = sum((x - mean) ** 2 for x in latency_series) / len(latency_series)
        std = math.sqrt(var)
        zscore = round((current_ms - mean) / max(std, 12.0), 2)

    return {
        "ok": True,
        "engine": "python-dag-rca",
        "root_node": root,
        "blast_radius": sorted(dependents),
        "zscore": zscore,
        "nodes": [{**n, "status": components.get(n["id"], "healthy")} for n in SERVICE_NODES],
        "edges": SERVICE_EDGES,
    }


class EngineHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 512 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"ok": True, "engine": "python-sentinel-analytics", "port": PORT})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        body = self._read_json()
        if self.path == "/analyze-url":
            res = analyze_url_performance(str(body.get("url", "")), str(body.get("mode", "external")))
            self._send_json(200 if res.get("ok") else 400, res)
            return
        if self.path == "/scan-traffic":
            res = scan_traffic_payload(
                str(body.get("payload", "")),
                str(body.get("source_ip", "0.0.0.0")),
                str(body.get("method", "GET")),
                str(body.get("path", "/")),
                body.get("headers") if isinstance(body.get("headers"), dict) else {},
            )
            self._send_json(200, res)
            return
        if self.path == "/topology-rca":
            res = solve_topology_rca(
                body.get("components") if isinstance(body.get("components"), dict) else {},
                [float(x) for x in body.get("latency_series", []) if isinstance(x, (int, float))],
                float(body.get("current_ms", 0.0)),
            )
            self._send_json(200, res)
            return
        self._send_json(404, {"error": "Not found"})


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    server = ReusableThreadingHTTPServer(("127.0.0.1", PORT), EngineHandler)
    print(f"[python-sentinel-engine] listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
