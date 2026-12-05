"""Listing verification （上架核查） orchestration.

One API call = one whole-round budget (``timeout``):

1. **Resolve** the print domain's A records inside that budget.  Only a fresh
   (unexpired) cache entry or an authoritative answer may be used — the 30s
   stale fallback of the plain query API is explicitly disabled here.  No
   addresses -> ``resolve_failed`` and no gateway is contacted.
2. **Check every address concurrently** against its preset local gateway:
   read the gateway's actual queue list (single-flight per gateway, see
   ``gateways.py``) and test membership of the requested queue.
3. **Per-address verdicts**: ``has_queue`` / ``missing_queue`` /
   ``unverified`` (with a machine-readable ``reason``).  When the call's
   budget expires, whatever is still pending comes back as ``unverified`` —
   verified results gathered so far are always returned.
4. ``listable`` is true only when *every* address confirmed the queue.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import time
from dataclasses import dataclass, field

from .gateways import GatewayChecker
from .resolver import RESULT_OK, Resolver
from .validation import normalize_domain

logger = logging.getLogger("print-proxy.listing")

STATUS_HAS_QUEUE = "has_queue"
STATUS_MISSING_QUEUE = "missing_queue"
STATUS_UNVERIFIED = "unverified"

RESULT_LISTABLE = "listable"
RESULT_NOT_LISTABLE = "not_listable"
RESULT_RESOLVE_FAILED = "resolve_failed"


@dataclass
class AddressCheck:
    address: str
    status: str
    reason: str | None
    message: str
    gateway: str | None = None
    queue_found: bool | None = None
    queues: list[str] | None = None
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class ListingOutcome:
    domain: str
    queue: str
    result: str
    listable: bool
    message: str
    timeout_seconds: float
    elapsed_seconds: float
    resolve: dict
    checks: list[AddressCheck] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = dataclasses.asdict(self)
        data["summary"] = {
            "total": len(self.checks),
            "has_queue": sum(1 for c in self.checks if c.status == STATUS_HAS_QUEUE),
            "missing_queue": sum(1 for c in self.checks if c.status == STATUS_MISSING_QUEUE),
            "unverified": sum(1 for c in self.checks if c.status == STATUS_UNVERIFIED),
        }
        return data


class ListingService:
    def __init__(self, resolver: Resolver, checker: GatewayChecker) -> None:
        self.resolver = resolver
        self.checker = checker
        self.stats: dict[str, int] = {
            "listing_checks": 0,
            "listable": 0,
            "not_listable": 0,
            "resolve_failed": 0,
        }

    async def check(self, domain: str, queue: str, timeout: float) -> ListingOutcome:
        name = normalize_domain(domain)
        timeout = float(timeout)
        started = time.monotonic()
        deadline = started + timeout
        self.stats["listing_checks"] += 1

        def elapsed() -> float:
            return round(time.monotonic() - started, 4)

        def remaining() -> float:
            return deadline - time.monotonic()

        # ---- 1) resolve inside the whole-round budget; fresh cache or
        #         authoritative answers only (stale fallback disabled).
        outcome = await self.resolver.query(
            name, timeout=max(0.01, remaining()), refresh=False, allow_stale=False
        )
        resolve_info = {
            "result": outcome.result,
            "source": outcome.source,
            "addresses": list(outcome.answers),
            "reason": outcome.reason,
            "message": outcome.message,
            "elapsed_seconds": outcome.elapsed_seconds,
        }
        if outcome.result != RESULT_OK or not outcome.answers:
            reason = outcome.reason or "no_a_record"
            self.stats["resolve_failed"] += 1
            return ListingOutcome(
                domain=name,
                queue=queue,
                result=RESULT_RESOLVE_FAILED,
                listable=False,
                message=(
                    f"查址失败：{outcome.message or reason}。"
                    "上架核查只使用未过期缓存或权威应答，不使用过期缓存回退"
                ),
                timeout_seconds=timeout,
                elapsed_seconds=elapsed(),
                resolve=resolve_info,
                checks=[],
            )

        addresses = list(outcome.answers)

        # ---- 2) check every address concurrently against its preset gateway.
        budget = remaining()
        if budget <= 0:
            checks = [
                AddressCheck(
                    address=addr,
                    status=STATUS_UNVERIFIED,
                    reason="budget_exhausted",
                    message="查址已耗尽整轮等待上限，未能向网关核实",
                    gateway=self.checker.registry.lookup(addr),
                )
                for addr in addresses
            ]
        else:
            checks = await asyncio.gather(
                *(self._check_address(addr, queue, budget) for addr in addresses)
            )

        # ---- 3) verdict: listable only when every address has the queue.
        listable = bool(checks) and all(c.status == STATUS_HAS_QUEUE for c in checks)
        if listable:
            result = RESULT_LISTABLE
            message = f"全部 {len(checks)} 台网关均确认存在队列「{queue}」，可上架"
            self.stats["listable"] += 1
        else:
            result = RESULT_NOT_LISTABLE
            missing = sum(1 for c in checks if c.status == STATUS_MISSING_QUEUE)
            unverified = sum(1 for c in checks if c.status == STATUS_UNVERIFIED)
            parts = []
            if missing:
                parts.append(f"{missing} 台清单缺少此队列")
            if unverified:
                parts.append(f"{unverified} 台未核实")
            message = (
                f"不可上架：{'，'.join(parts) if parts else '存在未确认地址'}。"
                "全部地址都确认有此队列才可上架"
            )
            self.stats["not_listable"] += 1

        return ListingOutcome(
            domain=name,
            queue=queue,
            result=result,
            listable=listable,
            message=message,
            timeout_seconds=timeout,
            elapsed_seconds=elapsed(),
            resolve=resolve_info,
            checks=list(checks),
        )

    async def _check_address(self, address: str, queue: str, budget: float) -> AddressCheck:
        started = time.monotonic()
        gateway = self.checker.registry.lookup(address)
        if gateway is None:
            return AddressCheck(
                address=address,
                status=STATUS_UNVERIFIED,
                reason="gateway_not_preset",
                message="该地址未配置预设本地网关，无法直连核实",
            )
        try:
            fetch = await self.checker.fetch_queues(gateway, budget)
        except Exception as exc:  # defensive: a shared-fetch crash must not 500 the call
            logger.exception("gateway fetch for %s via %s failed unexpectedly", address, gateway)
            return AddressCheck(
                address=address,
                status=STATUS_UNVERIFIED,
                reason="gateway_error",
                message=f"网关核实出现异常：{exc}",
                gateway=gateway,
                elapsed_seconds=round(time.monotonic() - started, 4),
            )
        elapsed = round(time.monotonic() - started, 4)
        if not fetch.ok:            return AddressCheck(
                address=address,
                status=STATUS_UNVERIFIED,
                reason=fetch.error or "gateway_error",
                message=fetch.detail or "网关核实失败",
                gateway=gateway,
                elapsed_seconds=elapsed,
            )
        found = queue in fetch.queues
        if found:
            return AddressCheck(
                address=address,
                status=STATUS_HAS_QUEUE,
                reason=None,
                message=f"网关实际清单包含队列「{queue}」",
                gateway=gateway,
                queue_found=True,
                queues=fetch.queues,
                elapsed_seconds=elapsed,
            )
        return AddressCheck(
            address=address,
            status=STATUS_MISSING_QUEUE,
            reason="queue_not_in_list",
            message=f"网关实际清单缺少队列「{queue}」",
            gateway=gateway,
            queue_found=False,
            queues=fetch.queues,
            elapsed_seconds=elapsed,
        )

    def stats_snapshot(self) -> dict[str, int]:
        return dict(self.stats)
