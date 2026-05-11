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

logger = logging.getLogger("agentwall.dashboard")

try:
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends
    from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
    import uvicorn
    _FASTAPI_AVAILABLE = True
except ImportError:
    _FASTAPI_AVAILABLE = False

_STATIC_DIR = Path(__file__).parent / "static"

# Keep last 500 events in memory for new dashboard connections
_EVENT_BUFFER: deque[dict] = deque(maxlen=500)


class DashboardServer:
    def __init__(self, config: DashboardConfig, bus: EventBus) -> None:
        if not _FASTAPI_AVAILABLE:
            raise ImportError("Install dashboard deps: pip install agentwall[dashboard]")

        self._config = config
        self._bus = bus
        self._app = self._build_app()
        self._server_task: asyncio.Task | None = None
        self._websockets: list[WebSocket] = []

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

        # ------------------------------------------------------------------
        # Auth dependency
        # ------------------------------------------------------------------
        def verify_token(token: str | None = None):
            if self._config.auth_token and token != self._config.auth_token:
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

        @app.get("/metrics", response_class=PlainTextResponse)
        async def metrics():
            from agentwall.observability.metrics import get_metrics_text
            return PlainTextResponse(get_metrics_text(), media_type="text/plain")

        @app.websocket("/ws")
        async def websocket_endpoint(ws: WebSocket):
            token = ws.query_params.get("token")
            if self._config.auth_token and token != self._config.auth_token:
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
