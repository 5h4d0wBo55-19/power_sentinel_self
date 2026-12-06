"""
SENTINEL - ERROR REMEDIATION | Monitored Target Web Application
---------------------------------------------------------------
A live FastAPI/Starlette microservice application ("EdgeCommerce Gateway")
that serves real HTML & JSON endpoints, emits structured operational logs,
and supports controlled fault injection + remediation hooks for SENTINEL.

Run standalone:
    python monitored_app.py
Default URL:
    http://127.0.0.1:8001/
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import os
from pathlib import Path
import threading
import time
from typing import Any

import uvicorn

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import HTMLResponse, JSONResponse
    USING_FASTAPI = True
except ImportError:
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, JSONResponse
    from starlette.routing import Route
    USING_FASTAPI = False


BASE_DIR = Path(__file__).resolve().parent
TARGET_HTML_PATH = BASE_DIR / "target_app.html"
PORT = int(os.environ.get("MONITORED_APP_PORT", "8001"))


class OperationalState:
    """Thread-safe runtime state for the monitored microservice components."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.time()
        self.request_count = 0
        self.error_count = 0
        self.active_fault: str | None = None
        self.fault_injected_at: str | None = None
        self.circuit_breaker_enabled = False
        self.memory_ballast: list[bytearray] = []
        self.db_connections_in_use = 4
        self.db_pool_max = 32
        self.logs: deque[dict[str, str]] = deque(maxlen=120)
        self.add_log("INFO", "api-gateway", "EdgeCommerce Gateway initialized on port " + str(PORT))
        self.add_log("INFO", "postgres-pool", "Primary connection pool ready (4/32 active)")
        self.add_log("INFO", "auth-service", "JWT verification worker healthy")
        self.add_log("INFO", "redis-cache", "Edge cache hydrated (checksum OK)")

    def add_log(self, level: str, service: str, message: str) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3] + "Z",
            "level": level,
            "service": service,
            "message": message,
        }
        with self._lock:
            self.logs.append(entry)

    def inject_fault(self, fault_type: str) -> dict[str, Any]:
        valid = {
            "db_pool_exhaustion",
            "auth_service_crash",
            "high_latency",
            "cache_corruption",
            "memory_leak",
        }
        if fault_type not in valid:
            return {"ok": False, "error": f"Unknown fault type: {fault_type}"}

        with self._lock:
            self.active_fault = fault_type
            self.fault_injected_at = datetime.now(timezone.utc).isoformat()
            self.circuit_breaker_enabled = False
            if fault_type == "db_pool_exhaustion":
                self.db_connections_in_use = self.db_pool_max
            elif fault_type == "memory_leak":
                # Allocate ~42 MB real resident memory ballast safely
                self.memory_ballast = [bytearray(6 * 1024 * 1024) for _ in range(7)]
                for buf in self.memory_ballast:
                    buf[0] = 1
                    buf[-1] = 1

        fault_logs = {
            "db_pool_exhaustion": (
                "CRITICAL",
                "postgres-pool",
                "FATAL: Connection pool exhausted (32/32 active, 18 queued); order-engine queries timing out",
            ),
            "auth_service_crash": (
                "CRITICAL",
                "auth-service",
                "Worker process exited (SIGSEGV); JWT token validation returning 502 Bad Gateway",
            ),
            "high_latency": (
                "WARNING",
                "order-engine",
                "Downstream inventory RPC stalled (>1650ms p99); SLA latency threshold breached",
            ),
            "cache_corruption": (
                "ERROR",
                "redis-cache",
                "Deserialization checksum mismatch on catalog keyspace; serving 500 Internal Server Error",
            ),
            "memory_leak": (
                "CRITICAL",
                "order-engine",
                "Unbounded worker buffer allocation detected (+42MB RSS spike); GC pause exceeding 400ms",
            ),
        }
        lvl, svc, msg = fault_logs[fault_type]
        self.add_log(lvl, svc, msg)
        return {"ok": True, "active_fault": fault_type, "injected_at": self.fault_injected_at}

    def execute_recovery(self, action: str) -> dict[str, Any]:
        with self._lock:
            current = self.active_fault

            if action == "flush_db_pool":
                if current == "db_pool_exhaustion":
                    self.active_fault = None
                    self.db_connections_in_use = 4
                    msg = "Flushed idle/leaked connections; postgres-pool restored (4/32 active)"
                    fixed = True
                else:
                    msg = "Flushed DB pool, but root fault persists"
                    fixed = current is None
                svc = "postgres-pool"

            elif action == "restart_auth":
                if current == "auth_service_crash":
                    self.active_fault = None
                    msg = "Restarted auth-service worker supervisor; JWT validation online"
                    fixed = True
                else:
                    msg = "Restarted auth-service, but active fault resides elsewhere"
                    fixed = current is None
                svc = "auth-service"

            elif action == "enable_circuit_breaker":
                if current == "high_latency":
                    self.active_fault = None
                    self.circuit_breaker_enabled = True
                    msg = "Circuit breaker engaged on stalled inventory RPC; fast-fallback active (<18ms)"
                    fixed = True
                else:
                    msg = "Circuit breaker toggled; underlying fault unchanged"
                    fixed = current is None
                svc = "order-engine"

            elif action == "clear_cache":
                if current == "cache_corruption":
                    self.active_fault = None
                    msg = "Purged corrupted redis-cache keyspace and rehydrated clean snapshot"
                    fixed = True
                else:
                    msg = "Cleared redis-cache, but fault was not cache-related"
                    fixed = current is None
                svc = "redis-cache"

            elif action == "release_memory":
                self.memory_ballast.clear()
                if current == "memory_leak":
                    self.active_fault = None
                    msg = "Recycled worker heap and freed 42MB leaked buffer allocations"
                    fixed = True
                else:
                    msg = "Triggered heap trim, but unrelated fault remains active"
                    fixed = current is None
                svc = "order-engine"

            elif action == "restore_all":
                self.active_fault = None
                self.db_connections_in_use = 4
                self.circuit_breaker_enabled = False
                self.memory_ballast.clear()
                msg = "Executed full service baseline reset across all components"
                svc = "api-gateway"
                fixed = True

            else:
                return {"ok": False, "fixed": False, "message": f"Unknown recovery action: {action}"}

        self.add_log("INFO" if fixed else "WARNING", svc, msg)
        return {"ok": True, "fixed": fixed, "action": action, "message": msg, "active_fault": self.active_fault}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            fault = self.active_fault
            uptime = round(time.time() - self.started_at, 1)
            components = {
                "api-gateway": "degraded" if fault in {"auth_service_crash", "high_latency", "db_pool_exhaustion"} else "healthy",
                "auth-service": "down" if fault == "auth_service_crash" else "healthy",
                "order-engine": (
                    "degraded" if fault in {"high_latency", "memory_leak", "db_pool_exhaustion"} else "healthy"
                ),
                "postgres-pool": "down" if fault == "db_pool_exhaustion" else "healthy",
                "redis-cache": "down" if fault == "cache_corruption" else "healthy",
            }
            overall = "healthy" if fault is None else ("critical" if fault in {"db_pool_exhaustion", "auth_service_crash", "cache_corruption"} else "degraded")
            return {
                "service": "EdgeCommerce Gateway",
                "status": overall,
                "active_fault": fault,
                "fault_injected_at": self.fault_injected_at,
                "uptime_sec": uptime,
                "request_count": self.request_count,
                "error_count": self.error_count,
                "db_connections": f"{self.db_connections_in_use}/{self.db_pool_max}",
                "circuit_breaker": self.circuit_breaker_enabled,
                "memory_ballast_mb": round(sum(len(b) for b in self.memory_ballast) / (1024 * 1024), 1),
                "components": components,
                "logs": list(self.logs)[-25:],
            }


state = OperationalState()


async def home_handler(request: Request) -> HTMLResponse:
    if TARGET_HTML_PATH.exists():
        return HTMLResponse(TARGET_HTML_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>EdgeCommerce Gateway</h1><p>target_app.html missing.</p>")


async def health_handler(request: Request) -> JSONResponse:
    start = time.perf_counter()
    with state._lock:
        state.request_count += 1
        fault = state.active_fault

    if fault == "high_latency":
        await asyncio.sleep(1.35)

    snap = state.snapshot()
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    snap["probe_latency_ms"] = elapsed_ms

    if fault in {"db_pool_exhaustion", "auth_service_crash", "cache_corruption"}:
        with state._lock:
            state.error_count += 1
        return JSONResponse(snap, status_code=503)

    return JSONResponse(snap, status_code=200)


async def orders_handler(request: Request) -> JSONResponse:
    with state._lock:
        state.request_count += 1
        fault = state.active_fault

    if fault == "high_latency":
        await asyncio.sleep(1.2)
    if fault == "db_pool_exhaustion":
        with state._lock:
            state.error_count += 1
        state.add_log("ERROR", "order-engine", "GET /api/orders failed: DB pool timeout (503)")
        return JSONResponse({"error": "Database connection pool exhausted", "code": 503}, status_code=503)
    if fault == "auth_service_crash":
        with state._lock:
            state.error_count += 1
        return JSONResponse({"error": "Upstream auth-service unreachable", "code": 502}, status_code=502)

    return JSONResponse({
        "orders": [
            {"id": "ORD-9041", "status": "fulfilled", "amount_usd": 149.00},
            {"id": "ORD-9042", "status": "processing", "amount_usd": 84.50},
            {"id": "ORD-9043", "status": "fulfilled", "amount_usd": 312.00},
        ],
        "circuit_breaker": state.circuit_breaker_enabled,
    })


async def auth_handler(request: Request) -> JSONResponse:
    with state._lock:
        state.request_count += 1
        fault = state.active_fault
    if fault == "auth_service_crash":
        with state._lock:
            state.error_count += 1
        state.add_log("ERROR", "auth-service", "GET /api/auth failed: worker offline (502)")
        return JSONResponse({"error": "Auth worker crashed", "code": 502}, status_code=502)
    return JSONResponse({"authenticated": True, "issuer": "sentinel-edge-auth", "latency_ms": 4.2})


async def catalog_handler(request: Request) -> JSONResponse:
    with state._lock:
        state.request_count += 1
        fault = state.active_fault
    if fault == "cache_corruption":
        with state._lock:
            state.error_count += 1
        state.add_log("ERROR", "redis-cache", "GET /api/catalog failed: corrupted cache frame (500)")
        return JSONResponse({"error": "Corrupted cache checksum", "code": 500}, status_code=500)
    return JSONResponse({
        "items": [
            {"sku": "NODE-X1", "name": "Edge Compute Node", "stock": 42},
            {"sku": "MESH-R4", "name": "Zero-Trust Mesh Router", "stock": 19},
        ]
    })


async def logs_handler(request: Request) -> JSONResponse:
    with state._lock:
        logs = list(state.logs)[-40:]
    return JSONResponse({"logs": logs})


async def inject_fault_handler(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    fault_type = str(body.get("fault", "")).strip()
    result = state.inject_fault(fault_type)
    status = 200 if result.get("ok") else 400
    return JSONResponse(result, status_code=status)


async def clear_fault_handler(request: Request) -> JSONResponse:
    result = state.execute_recovery("restore_all")
    return JSONResponse(result)


async def recover_handler(request: Request) -> JSONResponse:
    action = request.path_params.get("action", "")
    result = state.execute_recovery(action)
    status = 200 if result.get("ok") else 400
    return JSONResponse(result, status_code=status)


if USING_FASTAPI:
    app = FastAPI(title="EdgeCommerce Gateway (Monitored Target)")
    app.add_api_route("/", home_handler, methods=["GET"])
    app.add_api_route("/health", health_handler, methods=["GET"])
    app.add_api_route("/api/orders", orders_handler, methods=["GET"])
    app.add_api_route("/api/auth", auth_handler, methods=["GET"])
    app.add_api_route("/api/catalog", catalog_handler, methods=["GET"])
    app.add_api_route("/logs", logs_handler, methods=["GET"])
    app.add_api_route("/chaos/inject", inject_fault_handler, methods=["POST"])
    app.add_api_route("/chaos/clear", clear_fault_handler, methods=["POST"])
    app.add_api_route("/admin/recover/{action}", recover_handler, methods=["POST"])
else:
    app = Starlette(
        routes=[
            Route("/", home_handler, methods=["GET"]),
            Route("/health", health_handler, methods=["GET"]),
            Route("/api/orders", orders_handler, methods=["GET"]),
            Route("/api/auth", auth_handler, methods=["GET"]),
            Route("/api/catalog", catalog_handler, methods=["GET"]),
            Route("/logs", logs_handler, methods=["GET"]),
            Route("/chaos/inject", inject_fault_handler, methods=["POST"]),
            Route("/chaos/clear", clear_fault_handler, methods=["POST"]),
            Route("/admin/recover/{action}", recover_handler, methods=["POST"]),
        ]
    )


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
