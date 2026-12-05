"""Preset local gateway registry + per-gateway single-flight queue-list fetcher.

上架核查 (listing verification) reads the *actual* queue list from each local
gateway an A record points at.  Two rules live here:

1. **Preset registry** — the proxy only dials gateways it has been configured
   with (``GATEWAY_MAP`` env: JSON object or ``ip=url,ip=url``).  An A record
   whose address has no preset gateway cannot be verified and is reported as
   ``unverified / gateway_not_preset``.

2. **Single-flight per gateway** — at most one ``GET /queues`` request per
   gateway is ever in flight.  Concurrent listing checks that need the same
   gateway *attach* to the shared in-flight fetch instead of issuing their
   own.  Each caller waits with its own remaining budget via
   ``wait_for(shield(task), remaining)``: when a short call's budget expires
   it stops waiting, but the shared fetch keeps running, so a longer call
   still waiting on the same gateway receives the result when it arrives.

The fetch itself has its own cap (``GATEWAY_FETCH_TIMEOUT_SECONDS``, default
10s) that belongs to no individual caller, so a short caller's deadline never
aborts the shared fetch a longer caller relies on.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger("print-proxy.gateways")

DEFAULT_FETCH_TIMEOUT_SECONDS = 10.0


class GatewayRegistry:
    """Preset map of A-record address -> local gateway base URL."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self._map: dict[str, str] = dict(mapping or {})

    @classmethod
    def from_env(cls, raw: str | None = None) -> "GatewayRegistry":
        text = (raw if raw is not None else os.environ.get("GATEWAY_MAP", "")).strip()
        if not text:
            return cls({})
        if text.startswith("{"):
            data = json.loads(text)
            return cls({str(k).strip(): str(v).strip().rstrip("/") for k, v in data.items()})
        mapping: dict[str, str] = {}
        for pair in text.split(","):
            if "=" not in pair:
                continue
            ip, url = pair.split("=", 1)
            mapping[ip.strip()] = url.strip().rstrip("/")
        return cls(mapping)

    def lookup(self, address: str) -> str | None:
        return self._map.get(address)

    def snapshot(self) -> dict[str, str]:
        return dict(sorted(self._map.items()))


@dataclass
class QueueListFetch:
    """Outcome of one (possibly shared) gateway queue-list fetch."""

    ok: bool
    queues: list[str] = field(default_factory=list)
    gateway_name: str | None = None
    error: str | None = None  # gateway_timeout | gateway_unreachable | gateway_bad_response
    detail: str | None = None
    elapsed_seconds: float = 0.0


class GatewayChecker:
    """Fetches queue lists with one in-flight request per gateway."""

    def __init__(
        self,
        registry: GatewayRegistry,
        fetch_timeout: float = DEFAULT_FETCH_TIMEOUT_SECONDS,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.registry = registry
        self.fetch_timeout = float(fetch_timeout)
        self._client = client
        self._owns_client = client is None
        self._inflight: dict[str, asyncio.Task[QueueListFetch]] = {}
        self.stats: dict[str, int] = {
            "fetches_started": 0,
            "fetches_shared": 0,  # callers that attached to an in-flight fetch
            "fetch_failures": 0,
            "caller_timeouts": 0,  # callers whose own budget expired while waiting
        }

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.fetch_timeout, connect=min(3.0, self.fetch_timeout))
            )

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    def in_flight_snapshot(self) -> list[str]:
        return sorted(key for key, task in self._inflight.items() if not task.done())

    async def fetch_queues(self, gateway_url: str, budget_seconds: float) -> QueueListFetch:
        """Return the gateway's queue list, sharing one in-flight fetch.

        ``budget_seconds`` is *this caller's* remaining time; expiring it only
        abandons the wait, never the shared fetch.
        """
        task = self._inflight.get(gateway_url)
        if task is None or task.done():
            task = asyncio.create_task(self._do_fetch(gateway_url))
            self._inflight[gateway_url] = task
            self.stats["fetches_started"] += 1

            def _forget(done: asyncio.Task[QueueListFetch]) -> None:
                if self._inflight.get(gateway_url) is done:
                    self._inflight.pop(gateway_url, None)
                if not done.cancelled() and done.exception() is not None:
                    logger.warning("gateway fetch %s crashed: %s", gateway_url, done.exception())

            task.add_done_callback(_forget)
        else:
            self.stats["fetches_shared"] += 1

        try:
            return await asyncio.wait_for(asyncio.shield(task), max(0.01, budget_seconds))
        except TimeoutError:
            self.stats["caller_timeouts"] += 1
            return QueueListFetch(
                ok=False,
                error="check_timeout",
                detail=f"本次核查预算 {budget_seconds:.2f}s 到期时网关仍未应答（共享抓取仍在继续）",
            )

    async def _do_fetch(self, gateway_url: str) -> QueueListFetch:
        assert self._client is not None, "GatewayChecker.start() was not awaited"
        started = time.monotonic()
        try:
            response = await self._client.get(f"{gateway_url}/queues")
        except httpx.TimeoutException as exc:
            self.stats["fetch_failures"] += 1
            return QueueListFetch(
                ok=False,
                error="gateway_timeout",
                detail=f"网关在 {self.fetch_timeout:.0f}s 抓取上限内未应答：{exc.__class__.__name__}",
                elapsed_seconds=round(time.monotonic() - started, 4),
            )
        except httpx.HTTPError as exc:
            self.stats["fetch_failures"] += 1
            return QueueListFetch(
                ok=False,
                error="gateway_unreachable",
                detail=f"无法连接网关：{exc}",
                elapsed_seconds=round(time.monotonic() - started, 4),
            )
        elapsed = round(time.monotonic() - started, 4)
        if response.status_code != 200:
            self.stats["fetch_failures"] += 1
            return QueueListFetch(
                ok=False,
                error="gateway_bad_response",
                detail=f"网关返回 HTTP {response.status_code}",
                elapsed_seconds=elapsed,
            )
        try:
            payload: Any = response.json()
            queues_raw = payload["queues"]
            queues = [str(q) for q in queues_raw]
        except Exception as exc:
            self.stats["fetch_failures"] += 1
            return QueueListFetch(
                ok=False,
                error="gateway_bad_response",
                detail=f"网关应答不是合法的队列清单 JSON：{exc}",
                elapsed_seconds=elapsed,
            )
        return QueueListFetch(
            ok=True,
            queues=queues,
            gateway_name=str(payload.get("gateway")) if isinstance(payload, dict) else None,
            elapsed_seconds=elapsed,
        )

    def stats_snapshot(self) -> dict[str, Any]:
        return {
            "gateways": self.registry.snapshot(),
            "in_flight": self.in_flight_snapshot(),
            "fetch_timeout_seconds": self.fetch_timeout,
            "stats": dict(self.stats),
        }
