"""Sample local print gateway for the listing-verification （上架核查） demo.

A gateway is the thing a print domain's A record points at.  It serves the
*actual* queue list it currently offers, which the proxy reads directly when
verifying whether a queue may be listed on a domain.

Endpoints
---------
* ``GET  /queues``        -> ``{"gateway", "queues": [...]}`` after an optional
                             configurable response delay (simulates a slow
                             gateway for concurrency/timeout tests).
* ``GET  /healthz``       -> liveness.
* ``GET  /admin/state``   -> current config + counters.  ``max_concurrent``
                             is the highest number of simultaneously in-flight
                             ``/queues`` requests observed; the proxy's
                             per-gateway single-flight must keep it at 1.
* ``PUT  /admin/config``  -> replace queues and/or response delay at runtime
                             (demo/self-test convenience).

Run:  python -m app.gateway.server
Env:  GATEWAY_NAME, QUEUES (comma separated), RESPONSE_DELAY_SECONDS,
      HOST, PORT, LOG_LEVEL, UVICORN_LOG_LEVEL
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field


class GatewayState:
    def __init__(self, name: str, queues: list[str], delay: float) -> None:
        self.name = name
        self.queues = list(queues)
        self.delay = max(0.0, float(delay))
        self.stats: dict[str, int] = {
            "queue_list_requests": 0,
            "in_flight_now": 0,
            "max_concurrent": 0,
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "gateway": self.name,
            "queues": list(self.queues),
            "response_delay_seconds": self.delay,
            "stats": dict(self.stats),
        }


class ConfigBody(BaseModel):
    queues: list[str] | None = Field(default=None, description="新的队列清单（整体替换）")
    delay_seconds: float | None = Field(
        default=None, ge=0.0, le=300.0, description="应答 /queues 前的延迟（秒）"
    )


def create_app(state: GatewayState) -> FastAPI:
    app = FastAPI(title="Sample Print Gateway", version="1.0.0")
    app.state.gw = state

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"ok": True, "gateway": state.name, "time": time.time()}

    @app.get("/queues")
    async def list_queues() -> dict[str, Any]:
        stats = state.stats
        stats["queue_list_requests"] += 1
        stats["in_flight_now"] += 1
        stats["max_concurrent"] = max(stats["max_concurrent"], stats["in_flight_now"])
        try:
            if state.delay > 0:
                await asyncio.sleep(state.delay)
            return {
                "gateway": state.name,
                "queues": list(state.queues),
                "fetched_at": time.time(),
            }
        finally:
            stats["in_flight_now"] -= 1

    @app.get("/admin/state")
    async def admin_state() -> dict[str, Any]:
        return state.snapshot()

    @app.put("/admin/config")
    async def admin_config(body: ConfigBody) -> dict[str, Any]:
        if body.queues is not None:
            state.queues = [str(q) for q in body.queues]
        if body.delay_seconds is not None:
            state.delay = float(body.delay_seconds)
        return {"ok": True, **state.snapshot()}

    return app


def main() -> None:
    name = os.environ.get("GATEWAY_NAME") or os.uname().nodename
    queues = [q.strip() for q in os.environ.get("QUEUES", "").split(",") if q.strip()]
    delay = float(os.environ.get("RESPONSE_DELAY_SECONDS", "0"))
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "9000"))

    state = GatewayState(name=name, queues=queues, delay=delay)
    app = create_app(state)
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level=os.environ.get("UVICORN_LOG_LEVEL", "warning"),
        access_log=False,
    )


if __name__ == "__main__":
    main()
