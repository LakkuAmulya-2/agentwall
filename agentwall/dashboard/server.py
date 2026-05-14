"""
AgentWall real-time dashboard server.

FastAPI + WebSocket: push all events to connected browsers in real time.
Zero external JS framework — vanilla HTML/CSS/JS in static files.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections import deque
from pathlib import Path
from typing import Any

from agentwall.core.config import DashboardConfig
from agentwall.core.event_bus import AgentWallEvent, EventBus
from agentwall.safety.human_in_loop import HumanInTheLoop

logger = logging.getLogger("agentwall.dashboard")

try:
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends, Header
    from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
    import uvicorn
    _FASTAPI_AVAILABLE = True
except ImportError:
    _FASTAPI_AVAILABLE = False


def _extract_bearer(authorization: str | None) -> str | None:
    """Pull the token out of a ``Bearer <token>`` header, case-insensitively."""
    if not authorization:
        return None
    parts = authorization.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _ct_equal(a: str | None, b: str | None) -> bool:
    """Constant-time string comparison resistant to timing oracles."""
    if a is None or b is None:
        return False
    import hmac as _hmac
    return _hmac.compare_digest(a, b)

_STATIC_DIR = Path(__file__).parent / "static"

# Keep last 500 events in memory for new dashboard connections
_EVENT_BUFFER: deque[dict] = deque(maxlen=500)


class DashboardServer:
    def __init__(self, config: DashboardConfig, bus: EventBus, wall: Any | None = None) -> None:
        if not _FASTAPI_AVAILABLE:
            raise ImportError("Install dashboard deps: pip install agentwall[dashboard]")

        self._config = config
        self._bus = bus
        self._wall = wall
        self._app = self._build_app()
        self._server_task: asyncio.Task | None = None
        self._websockets: list[WebSocket] = []

        # Initialize audit query engine
        audit_log_path = wall.config.observability.audit_log_path if wall else "./agentwall_audit.jsonl"
        from agentwall.observability.audit_query import AuditLogQueryEngine
        self._audit_query = AuditLogQueryEngine(audit_log_path)

        # Startup security checks
        environment = wall.config.environment if wall else "production"
        if environment == "production" and config.auth_token is None:
            logger.critical(
                "SECURITY WARNING: AgentWall dashboard is running in production mode "
                "without an auth token. Set DashboardConfig.auth_token or the "
                "AGENTWALL_DASHBOARD_TOKEN environment variable to secure the dashboard."
            )

        # Subscribe to all events
        bus.subscribe_all(self._on_event)

    async def _on_event(self, event: AgentWallEvent) -> None:
        data = event.to_dict()
        _EVENT_BUFFER.append(data)
        payload = json.dumps(data)
        dead = []
        for ws in list(self._websockets):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._websockets.remove(ws)

    def _build_app(self) -> "FastAPI":
        app = FastAPI(title="AgentWall Dashboard", version="1.0.0", docs_url=None, redoc_url=None)

        # Capture environment for use inside route closures
        _environment = self._wall.config.environment if self._wall else "production"

        # ------------------------------------------------------------------
        # Auth dependency — accepts ?token=… (legacy) or
        # `Authorization: Bearer <token>` header (preferred / standard).
        # Comparisons are constant-time to defeat timing oracles.
        # ------------------------------------------------------------------
        def verify_token(
            token: str | None = None,
            authorization: str | None = Header(default=None),
        ):
            supplied = token or _extract_bearer(authorization)
            configured = self._config.auth_token
            if _environment != "development":
                if not configured or not _ct_equal(supplied, configured):
                    raise HTTPException(status_code=403, detail="Invalid or missing token")
            elif configured and not _ct_equal(supplied, configured):
                raise HTTPException(status_code=403, detail="Invalid token")

        # ------------------------------------------------------------------
        # Static files
        # ------------------------------------------------------------------
        if _STATIC_DIR.exists():
            app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

        # ------------------------------------------------------------------
        # Routes
        # ------------------------------------------------------------------
        @app.get("/", response_class=HTMLResponse)
        async def index():
            html_path = _STATIC_DIR / "index.html"
            if html_path.exists():
                return HTMLResponse(html_path.read_text(encoding="utf-8"))
            return HTMLResponse("<h1>AgentWall Dashboard</h1><p>Connect via WebSocket at /ws</p>")

        @app.get("/api/events")
        async def get_events(limit: int = 100, _=Depends(verify_token)):
            events = list(_EVENT_BUFFER)[-limit:]
            return JSONResponse({"events": events, "total": len(_EVENT_BUFFER)})

        @app.get("/api/health")
        async def health():
            return JSONResponse({"status": "ok", "version": "1.0.0"})

        @app.get("/api/runs")
        async def get_runs(_=Depends(verify_token)):
            if self._wall is None:
                raise HTTPException(status_code=404, detail="Run state unavailable")
            return JSONResponse({"active_runs": self._wall.get_active_runs()})

        @app.post("/api/runs/{run_id}/kill")
        async def kill_run(run_id: str, payload: dict[str, str] | None = None, _=Depends(verify_token)):
            reason = (payload or {}).get("reason", "manual kill requested")
            if self._wall is None or not self._wall.kill_run(run_id, reason):
                raise HTTPException(status_code=404, detail="Run not found or already completed")
            return JSONResponse({"status": "ok", "run_id": run_id, "reason": reason})

        @app.get("/api/hitl/pending")
        async def hitl_pending(_=Depends(verify_token)):
            return JSONResponse({"pending": [r.to_dict() for r in HumanInTheLoop.get_pending_requests()]})

        @app.post("/api/hitl/{request_id}")
        async def hitl_action(request_id: str, payload: dict[str, str], _=Depends(verify_token)):
            action = payload.get("action", "")
            if action not in {"approve", "deny"}:
                raise HTTPException(status_code=400, detail="action must be approve or deny")
            success = HumanInTheLoop.approve(request_id) if action == "approve" else HumanInTheLoop.deny(request_id)
            if not success:
                raise HTTPException(status_code=404, detail="HITL request not found")
            return JSONResponse({"status": "ok", "request_id": request_id, "action": action})

        @app.get("/api/policies")
        async def get_policies(_=Depends(verify_token)):
            policy_file = self._wall.config.governance.policy_file if self._wall else None
            if policy_file is None:
                raise HTTPException(status_code=404, detail="Policy file not configured")
            policy_path = Path(policy_file)
            if not policy_path.exists():
                raise HTTPException(status_code=404, detail="Policy file not found")
            return JSONResponse({"policy": policy_path.read_text(encoding="utf-8")})

        @app.post("/api/policies")
        async def save_policies(payload: dict[str, Any], _=Depends(verify_token)):
            if not self._config.allow_policy_edit:
                raise HTTPException(
                    status_code=403,
                    detail="Policy editing is disabled. Set DashboardConfig.allow_policy_edit=True to enable.",
                )
            policy_text = payload.get("policy")
            if policy_text is None:
                raise HTTPException(status_code=400, detail="Missing policy content")
            policy_file = self._wall.config.governance.policy_file if self._wall else None
            if policy_file is None:
                raise HTTPException(status_code=404, detail="Policy file not configured")
            policy_path = Path(policy_file)
            policy_path.write_text(policy_text, encoding="utf-8")
            return JSONResponse({"status": "ok", "message": "Policy file saved", "path": str(policy_path)})

        @app.get("/api/audit/summary")
        async def audit_summary(_=Depends(verify_token)):
            summary = self._audit_query.get_summary()
            return JSONResponse(summary)

        @app.get("/api/audit/query")
        async def audit_query_endpoint(
            agent_id: str | None = None,
            run_id: str | None = None,
            event_type: str | None = None,
            threat_type: str | None = None,
            limit: int = 100,
            offset: int = 0,
            _=Depends(verify_token),
        ):
            from agentwall.observability.audit_query import AuditQuery
            q = AuditQuery(
                agent_id=agent_id,
                run_id=run_id,
                event_type=event_type,
                threat_type=threat_type,
                limit=limit,
                offset=offset,
            )
            records, total = self._audit_query.query(q)
            return JSONResponse({
                "records": records,
                "total": total,
                "limit": limit,
                "offset": offset,
            })

        @app.get("/api/compliance/report")
        async def compliance_report(
            standards: str = "gdpr,hipaa",
            _=Depends(verify_token),
        ):
            from agentwall.governance.compliance_reporter import ComplianceReportGenerator
            from agentwall.observability.audit_query import AuditQuery

            standards_list = [s.strip() for s in standards.split(",")]
            q = AuditQuery(limit=999999)
            records, _ = self._audit_query.query(q)

            generator = ComplianceReportGenerator(
                organization=self._wall.config.tags.get("organization", "AgentWall Customer") if self._wall else "AgentWall Customer"
            )
            report = generator.generate_report(records, standards_list)
            return JSONResponse(report.to_dict())

        @app.get("/api/hitl/queue")
        async def hitl_queue(_=Depends(verify_token)):
            from agentwall.safety.human_in_loop import HumanInTheLoop
            pending = HumanInTheLoop.get_pending_requests()
            return JSONResponse({
                "pending_count": len(pending),
                "pending_requests": [r.to_dict() for r in pending],
            })

        @app.get("/api/stats/rate_limiter")
        async def rate_limiter_stats(_=Depends(verify_token)):
            if self._wall and self._wall._tool_rate_limiter:
                stats = self._wall._tool_rate_limiter.get_stats()
                return JSONResponse(stats)
            return JSONResponse({"status": "not_available"})


        @app.get("/metrics", response_class=PlainTextResponse)
        async def metrics():
            from agentwall.observability.metrics import get_metrics_text
            return PlainTextResponse(get_metrics_text(), media_type="text/plain")

        @app.websocket("/ws")
        async def websocket_endpoint(ws: WebSocket):
            # Accept token via ?token=… or Sec-WebSocket-Protocol / Authorization
            token = ws.query_params.get("token") or _extract_bearer(
                ws.headers.get("authorization")
            )
            configured = self._config.auth_token
            if _environment != "development":
                if not configured or not _ct_equal(token, configured):
                    await ws.close(code=4003)
                    return
            elif configured and not _ct_equal(token, configured):
                await ws.close(code=4003)
                return

            await ws.accept()
            self._websockets.append(ws)

            # Send buffered history
            for event_data in list(_EVENT_BUFFER):
                try:
                    await ws.send_text(json.dumps(event_data))
                except Exception:
                    break

            try:
                while True:
                    await asyncio.sleep(30)
                    await ws.send_text(json.dumps({"type": "ping"}))
            except WebSocketDisconnect:
                pass
            finally:
                if ws in self._websockets:
                    self._websockets.remove(ws)

        return app

    async def start(self) -> None:
        config = uvicorn.Config(
            self._app,
            host=self._config.host,
            port=self._config.port,
            log_level="warning",
            loop="asyncio",
        )
        server = uvicorn.Server(config)
        self._server_task = asyncio.create_task(server.serve())
        # Small wait to let server bind
        await asyncio.sleep(0.2)

    async def shutdown(self) -> None:
        if self._server_task:
            self._server_task.cancel()
            try:
                await self._server_task
            except asyncio.CancelledError:
                pass
