"""Unit tests for listing verification （上架核查）.

Covers:
* GatewayRegistry env parsing;
* per-gateway single-flight: concurrent callers share ONE gateway fetch, a
  short caller's timeout never cancels the shared fetch a longer caller is
  still waiting on;
* ListingService orchestration: listable / queue mismatch / unpreset gateway /
  resolve failure (stale fallback explicitly disabled).
"""

from __future__ import annotations

import asyncio
import random
import time

import httpx
import pytest

from app.proxy.cache import DnsCache  # noqa: F401  (imported for parity fixtures)
from app.proxy.dns_client import PendingQuery
from app.proxy.gateways import GatewayChecker, GatewayRegistry
from app.proxy.listing import ListingService
from app.proxy.resolver import Resolver


# --------------------------------------------------------------------------- fakes
class FakeDnsClient:
    """Same stand-in as test_core: hands out PendingQuery, never answers."""

    def __init__(self) -> None:
        self.submitted: list[PendingQuery] = []

    def submit(self, domain: str, epoch: int) -> PendingQuery:
        loop = asyncio.get_running_loop()
        pending = PendingQuery(
            txid=random.randint(1, 0xFFFF),
            domain=domain,
            epoch=epoch,
            future=loop.create_future(),
            sent_at=time.monotonic(),
        )
        self.submitted.append(pending)
        return pending


class GatewayHub:
    """MockTransport handler emulating several gateways with per-gateway delay."""

    def __init__(self, config: dict[str, tuple[float, list[str]]]) -> None:
        self.config = config
        self.calls: dict[str, int] = {}
        self.in_flight: dict[str, int] = {}
        self.max_concurrent: dict[str, int] = {}

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        base = f"{request.url.scheme}://{request.url.host}:{request.url.port}"
        delay, queues = self.config[base]
        self.calls[base] = self.calls.get(base, 0) + 1
        self.in_flight[base] = self.in_flight.get(base, 0) + 1
        self.max_concurrent[base] = max(
            self.max_concurrent.get(base, 0), self.in_flight[base]
        )
        try:
            if delay:
                await asyncio.sleep(delay)
            return httpx.Response(200, json={"gateway": base, "queues": queues})
        finally:
            self.in_flight[base] -= 1


def make_checker(config: dict[str, tuple[float, list[str]]],
                 mapping: dict[str, str] | None = None) -> tuple[GatewayChecker, GatewayHub]:
    hub = GatewayHub(config)
    mapping = mapping if mapping is not None else {
        f"10.0.0.{i + 1}": base for i, base in enumerate(config)
    }
    client = httpx.AsyncClient(transport=httpx.MockTransport(hub))
    checker = GatewayChecker(GatewayRegistry(mapping), fetch_timeout=5.0, client=client)
    return checker, hub


def make_service(checker: GatewayChecker) -> tuple[ListingService, Resolver]:
    resolver = Resolver("127.0.0.1", 1)  # UDP socket never started
    resolver._client = FakeDnsClient()  # type: ignore[assignment]
    return ListingService(resolver, checker), resolver


# --------------------------------------------------------------------------- registry
def test_registry_parses_json_and_pairs():
    reg = GatewayRegistry.from_env('{"10.0.0.1": "http://gw-a:9000/", "10.0.0.2":"http://gw-b:9000"}')
    assert reg.lookup("10.0.0.1") == "http://gw-a:9000"  # trailing slash stripped
    assert reg.lookup("10.0.0.2") == "http://gw-b:9000"
    assert reg.lookup("10.9.9.9") is None

    reg2 = GatewayRegistry.from_env("10.0.0.1=http://gw-a:9000, 10.0.0.3=http://gw-c:9000")
    assert reg2.lookup("10.0.0.3") == "http://gw-c:9000"
    assert GatewayRegistry.from_env("").snapshot() == {}


# --------------------------------------------------------------------------- single-flight
async def test_single_flight_shared_fetch_and_short_caller_timeout():
    checker, hub = make_checker({"http://gw-a:9000": (0.6, ["a4", "a3"])})
    url = "http://gw-a:9000"

    short = asyncio.create_task(checker.fetch_queues(url, budget_seconds=0.15))
    long_ = asyncio.create_task(checker.fetch_queues(url, budget_seconds=2.0))
    short_res, long_res = await asyncio.gather(short, long_)

    # Short caller's own budget expired -> check_timeout, but the shared fetch
    # kept running and the long caller still got the real queue list.
    assert not short_res.ok and short_res.error == "check_timeout"
    assert long_res.ok and long_res.queues == ["a4", "a3"]
    assert hub.calls[url] == 1                      # exactly one fetch in flight
    assert hub.max_concurrent[url] == 1             # gateway never saw concurrency
    assert checker.stats["fetches_started"] == 1
    assert checker.stats["fetches_shared"] == 1
    assert checker.stats["caller_timeouts"] == 1
    # After completion the slot is free again for a fresh fetch.
    assert checker.in_flight_snapshot() == []
    again = await checker.fetch_queues(url, budget_seconds=2.0)
    assert again.ok and hub.calls[url] == 2


async def test_unpreset_gateway_is_unverified_without_any_fetch():
    checker, hub = make_checker({"http://gw-a:9000": (0.0, ["a4"])})
    service, resolver = make_service(checker)
    resolver.cache.put("mixed.local", ["10.0.0.1", "10.99.0.9"], ttl=60)

    outcome = await service.check("mixed.local", "a4", timeout=2.0)
    assert outcome.result == "not_listable" and not outcome.listable
    by_addr = {c.address: c for c in outcome.checks}
    assert by_addr["10.0.0.1"].status == "has_queue"
    missing = by_addr["10.99.0.9"]
    assert missing.status == "unverified" and missing.reason == "gateway_not_preset"
    assert missing.gateway is None
    assert hub.calls.get("http://gw-a:9000", 0) == 1  # only the preset one dialed


# --------------------------------------------------------------------------- listing flow
async def test_listable_when_all_gateways_have_the_queue():
    checker, _hub = make_checker({
        "http://gw-a:9000": (0.0, ["a4", "a3"]),
        "http://gw-b:9000": (0.0, ["a4"]),
    })
    service, resolver = make_service(checker)
    resolver.cache.put("ok.local", ["10.0.0.1", "10.0.0.2"], ttl=60)

    outcome = await service.check("ok.local", "a4", timeout=2.0)
    assert outcome.result == "listable" and outcome.listable
    assert outcome.resolve["source"] == "cache"     # fresh cache used for resolve
    assert all(c.status == "has_queue" for c in outcome.checks)
    assert outcome.to_dict()["summary"] == {
        "total": 2, "has_queue": 2, "missing_queue": 0, "unverified": 0,
    }


async def test_queue_mismatch_reports_actual_lists():
    checker, _hub = make_checker({
        "http://gw-a:9000": (0.0, ["a4", "a3"]),
        "http://gw-b:9000": (0.0, ["labels"]),   # lacks the requested queue
    })
    service, resolver = make_service(checker)
    resolver.cache.put("mm.local", ["10.0.0.1", "10.0.0.2"], ttl=60)

    outcome = await service.check("mm.local", "a4", timeout=2.0)
    assert outcome.result == "not_listable" and not outcome.listable
    by_addr = {c.address: c for c in outcome.checks}
    assert by_addr["10.0.0.1"].status == "has_queue"
    miss = by_addr["10.0.0.2"]
    assert miss.status == "missing_queue" and miss.reason == "queue_not_in_list"
    assert miss.queues == ["labels"]                 # actual list is reported
    assert miss.queue_found is False


async def test_resolve_failure_never_contacts_gateways_and_ignores_stale():
    checker, hub = make_checker({"http://gw-a:9000": (0.0, ["a4"])})
    service, resolver = make_service(checker)
    # Stale entry (expired 5s ago, inside the 30s stale window): the plain
    # query API would fall back to it after a timeout; listing must NOT.
    resolver.cache.put("gone.local", ["10.0.0.1"], ttl=60)
    entry = resolver.cache.get_any("gone.local")
    assert entry is not None
    object.__setattr__(entry, "fetched_at", time.monotonic() - 65)
    object.__setattr__(entry, "expires_at", time.monotonic() - 5)

    outcome = await service.check("gone.local", "a4", timeout=0.1)
    assert outcome.result == "resolve_failed" and not outcome.listable
    assert outcome.resolve["reason"] == "dns_timeout"
    assert outcome.checks == []
    assert hub.calls == {}                            # no gateway was contacted
    assert "不允许使用过期缓存回退" in (outcome.resolve["message"] or "")


async def test_concurrent_checks_expire_independently_long_call_continues():
    """Headline scenario: one slow gateway, a short and a long check together.

    The short call returns at its own deadline with the slow gateway marked
    unverified; the shared fetch keeps running and the long call — waiting on
    the same gateway — still completes and confirms the queue.
    """
    checker, hub = make_checker({
        "http://gw-fast:9000": (0.0, ["a4"]),
        "http://gw-slow:9000": (0.8, ["a4"]),
    }, mapping={"10.0.0.1": "http://gw-fast:9000", "10.0.0.2": "http://gw-slow:9000"})
    service, resolver = make_service(checker)
    resolver.cache.put("slow.local", ["10.0.0.1", "10.0.0.2"], ttl=60)

    t0 = time.monotonic()
    short_task = asyncio.create_task(service.check("slow.local", "a4", timeout=0.3))
    long_task = asyncio.create_task(service.check("slow.local", "a4", timeout=3.0))
    short, long_ = await asyncio.gather(short_task, long_task)
    total = time.monotonic() - t0

    # Short call: expired at ~0.3s; fast gateway verified, slow one unverified.
    assert 0.25 <= short.elapsed_seconds < 0.9
    assert short.result == "not_listable" and not short.listable
    by_addr = {c.address: c for c in short.checks}
    assert by_addr["10.0.0.1"].status == "has_queue"
    slow_short = by_addr["10.0.0.2"]
    assert slow_short.status == "unverified" and slow_short.reason == "check_timeout"

    # Long call: kept waiting on the same gateway and got the shared result.
    assert long_.result == "listable" and long_.listable
    assert all(c.status == "has_queue" for c in long_.checks)
    assert 0.7 <= long_.elapsed_seconds < 2.0
    assert total < 2.0  # ran concurrently, not sequentially

    # The slow gateway saw exactly ONE fetch despite two API calls.
    assert hub.calls["http://gw-slow:9000"] == 1
    assert hub.max_concurrent["http://gw-slow:9000"] == 1
    assert checker.stats["fetches_shared"] >= 1
