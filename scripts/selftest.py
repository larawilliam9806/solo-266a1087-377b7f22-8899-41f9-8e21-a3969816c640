#!/usr/bin/env python3
"""End-to-end self-test for the campus print proxy DNS system.

Boots the REAL deliverable processes on loopback ephemeral-ish ports:

  * `python -m app.auth_dns.server`      (dnslib UDP + FastAPI admin)
  * `python -m uvicorn app.proxy.main:app` (FastAPI query API)

Then exercises, with real UDP packets and real HTTP:

  1. normal authoritative A lookup + multi-address answer;
  2. cache hit with zero new authoritative queries;
  3. TTL expiry -> authoritative re-query;
  4. per-call timeout -> stale fallback for addresses expired <= 30s;
  5. a late valid reply after timeout still refreshes the cache;
  6. pure timeout with no stale entry -> failure reason; late reply caches;
  7. concurrent calls with different timeouts time independently;
  8. NXDOMAIN clears cached addresses;
  9. revocation while a delayed old answer is in flight:
       - timed-out caller never gets the old address and it is never cached;
       - still-waiting caller receives a `revoked` failure, not addresses;
 10. input validation and the demo page;
 11. listing verification （上架核查） with three real gateway processes:
       - all gateways confirm the queue -> listable;
       - queue mismatch on one gateway -> not_listable with the actual lists;
       - A record without a preset gateway -> unverified/gateway_not_preset;
       - resolution inside the whole-round budget uses fresh cache or
         authoritative answers only (stale fallback explicitly refused);
       - concurrent checks time independently: the short call returns the
         slow gateway as unverified while the long call — sharing the ONE
         in-flight fetch to that gateway — still completes (single-flight
         proven by the gateway's own max_concurrent counter).

Usage:  python scripts/selftest.py
Exit code is 0 only when every check passes.  A JSON report is written to
reports/selftest-report.json and service logs to a temp directory (printed).
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord  # noqa: E402

REPORT_PATH = ROOT / "reports" / "selftest-report.json"

SEEDS: list[tuple[str, list[str], int, float]] = [
    ("print.campus.local", ["10.20.0.11", "10.20.0.12"], 60, 0.0),
    ("ttlshort.campus.local", ["10.20.0.99"], 1, 0.0),
    ("late.refresh.campus.local", ["10.30.0.7"], 1, 1.2),
    ("timeout.only.campus.local", ["10.60.0.5"], 60, 1.5),
    ("concurrent.campus.local", ["10.40.0.9"], 60, 1.0),
    ("revoke.inflight.campus.local", ["10.50.0.31"], 60, 2.2),
    ("revoke.waiting.campus.local", ["10.51.0.44"], 60, 1.2),
    # listing-verification domains （上架核查）
    ("multi.gw.campus.local", ["10.20.0.11", "10.20.0.12"], 60, 0.0),
    ("slow.gw.campus.local", ["10.20.0.11", "10.20.0.21"], 60, 0.0),
    ("unknown.gw.campus.local", ["10.20.0.11", "10.99.0.1"], 60, 0.0),
    ("stale.only.campus.local", ["10.20.0.11"], 1, 1.5),
]

# Sample gateway processes: name -> (queues, response delay seconds).
# Their loopback ports are chosen at runtime; the proxy learns the mapping
# A-record-IP -> gateway URL via GATEWAY_MAP.
GATEWAYS: dict[str, tuple[list[str], float]] = {
    "gateway-a": (["a4-color", "a4-mono", "a3-mono"], 0.0),
    "gateway-b": (["a4-mono", "labels"], 0.0),
    "gateway-c": (["a4-mono"], 2.5),
}
GATEWAY_IPS = {"gateway-a": "10.20.0.11", "gateway-b": "10.20.0.12", "gateway-c": "10.20.0.21"}


def free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def dns_a_query_sync(name: str, port: int, timeout: float = 3.0) -> tuple[int, list[str]]:
    """Direct dnslib UDP query against the authoritative server."""
    request = DNSRecord(DNSHeader(id=random.randint(1, 0xFFFF), qr=0, rd=1))
    request.add_question(DNSQuestion(name, QTYPE.A, CLASS.IN))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(request.pack(), ("127.0.0.1", port))
        data, _ = sock.recvfrom(4096)
        message = DNSRecord.parse(data)
        ips = [str(rr.rdata) for rr in message.rr if rr.rtype == QTYPE.A]
        return int(message.header.rcode), ips
    finally:
        sock.close()


class Recorder:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.passed = 0
        self.failed = 0

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        ok = bool(condition)
        self.checks.append({"name": name, "ok": ok, "detail": detail})
        if ok:
            self.passed += 1
            print(f"  \033[32mPASS\033[0m  {name}" + (f"  — {detail}" if detail else ""))
        else:
            self.failed += 1
            print(f"  \033[31mFAIL\033[0m  {name}" + (f"  — {detail}" if detail else ""))
        return ok


async def wait_http_ok(url: str, timeout: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(timeout=1.5) as client:
        while time.monotonic() < deadline:
            try:
                response = await client.get(url)
                if response.status_code == 200:
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.25)
    return False


def tail(path: Path, lines: int = 25) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        return "\n".join(text.splitlines()[-lines:])
    except Exception as exc:
        return f"(cannot read {path}: {exc})"


async def main() -> int:
    rec = Recorder()
    dns_port = free_udp_port()
    auth_admin_port = free_tcp_port()
    proxy_port = free_tcp_port()
    gateway_ports = {name: free_tcp_port() for name in GATEWAYS}
    log_dir = Path(tempfile.mkdtemp(prefix="pp-selftest-"))
    auth_log = log_dir / "auth.log"
    proxy_log = log_dir / "proxy.log"
    print(f"== self-test ports: DNS/UDP={dns_port} auth-admin={auth_admin_port} proxy={proxy_port}")
    print(f"== gateway ports: {gateway_ports}")
    print(f"== service logs: {log_dir}")

    base_env = os.environ.copy()
    base_env["PYTHONPATH"] = str(ROOT) + (
        os.pathsep + base_env["PYTHONPATH"] if base_env.get("PYTHONPATH") else ""
    )
    base_env["PYTHONUNBUFFERED"] = "1"

    auth_env = base_env.copy()
    auth_env.update({
        "DNS_HOST": "127.0.0.1",
        "DNS_PORT": str(dns_port),
        "ADMIN_HOST": "127.0.0.1",
        "ADMIN_PORT": str(auth_admin_port),
        "PROXY_INTERNAL_URL": f"http://127.0.0.1:{proxy_port}",
        "ZONE_FILE": "",
        "LOG_LEVEL": "WARNING",
        "UVICORN_LOG_LEVEL": "warning",
    })
    gateway_map = {
        GATEWAY_IPS[name]: f"http://127.0.0.1:{gateway_ports[name]}" for name in GATEWAYS
    }
    proxy_env = base_env.copy()
    proxy_env.update({
        "AUTH_DNS_HOST": "127.0.0.1",
        "AUTH_DNS_PORT": str(dns_port),
        "AUTH_ADMIN_URL": f"http://127.0.0.1:{auth_admin_port}",
        "STALE_WINDOW_SECONDS": "30",
        "GATEWAY_MAP": json.dumps(gateway_map),
        "GATEWAY_FETCH_TIMEOUT_SECONDS": "10",
        "LOG_LEVEL": "WARNING",
    })

    auth_proc = subprocess.Popen(
        [sys.executable, "-m", "app.auth_dns.server"],
        cwd=str(ROOT), env=auth_env,
        stdout=open(auth_log, "wb"), stderr=subprocess.STDOUT,
    )
    proxy_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.proxy.main:app",
         "--host", "127.0.0.1", "--port", str(proxy_port)],
        cwd=str(ROOT), env=proxy_env,
        stdout=open(proxy_log, "wb"), stderr=subprocess.STDOUT,
    )
    gateway_procs: list[subprocess.Popen] = []
    for name, (queues, delay) in GATEWAYS.items():
        gw_env = base_env.copy()
        gw_env.update({
            "GATEWAY_NAME": name,
            "QUEUES": ",".join(queues),
            "RESPONSE_DELAY_SECONDS": str(delay),
            "HOST": "127.0.0.1",
            "PORT": str(gateway_ports[name]),
            "UVICORN_LOG_LEVEL": "warning",
        })
        gateway_procs.append(subprocess.Popen(
            [sys.executable, "-m", "app.gateway.server"],
            cwd=str(ROOT), env=gw_env,
            stdout=open(log_dir / f"{name}.log", "wb"), stderr=subprocess.STDOUT,
        ))

    try:
        if not await wait_http_ok(f"http://127.0.0.1:{auth_admin_port}/admin/health"):
            print("!! authoritative admin did not start. auth log tail:\n" + tail(auth_log))
            return 2
        if not await wait_http_ok(f"http://127.0.0.1:{proxy_port}/healthz"):
            print("!! proxy did not start. proxy log tail:\n" + tail(proxy_log))
            print("---- auth log ----\n" + tail(auth_log))
            return 2
        for name in GATEWAYS:
            if not await wait_http_ok(f"http://127.0.0.1:{gateway_ports[name]}/healthz"):
                print(f"!! gateway {name} did not start. log tail:\n"
                      + tail(log_dir / f"{name}.log"))
                return 2
        print("== both services healthy\n")

        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{proxy_port}", timeout=20.0
        ) as client:
            # ------------------------------------------------------------ seed
            print("[seed] writing demo zone through proxy passthrough")
            for name, ips, ttl, delay in SEEDS:
                resp = await client.put(
                    f"/admin/auth/domains/{name}",
                    json={"addresses": ips, "ttl": ttl, "delay": delay},
                )
                if resp.status_code != 200:
                    rec.check(f"seed {name}", False, resp.text)
            rec.check("seed all demo domains", True, f"{len(SEEDS)} domains")

            rcode, ips = await asyncio.to_thread(
                dns_a_query_sync, "print.campus.local", dns_port
            )
            rec.check(
                "UDP 权威端直查 print.campus.local 返回两条 A",
                rcode == 0 and set(ips) == {"10.20.0.11", "10.20.0.12"},
                f"rcode={rcode} ips={ips}",
            )

            async def auth_stats() -> dict[str, Any]:
                return (await client.get("/admin/auth/state")).json()["stats"]

            async def cache_json() -> dict[str, Any]:
                return (await client.get("/admin/cache")).json()

            def cache_entry(payload: dict[str, Any], domain: str) -> dict[str, Any] | None:
                return next((e for e in payload["entries"] if e["domain"] == domain), None)

            async def wait_stat(key: str, minimum: int, timeout: float = 4.0) -> bool:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    payload = await cache_json()
                    if payload.get("stats", {}).get(key, 0) >= minimum:
                        return True
                    await asyncio.sleep(0.1)
                return False

            # ------------------------------------------------- 1. normal lookup
            print("\n[1] normal authoritative lookup")
            t0 = time.monotonic()
            resp = await client.get("/v1/a/print.campus.local", params={"timeout": 2})
            dt = time.monotonic() - t0
            j = resp.json()
            rec.check(
                "正常查址: result=ok, source=authoritative",
                j.get("result") == "ok" and j.get("source") == "authoritative",
                json.dumps(j, ensure_ascii=False),
            )
            rec.check(
                "正常查址: 返回全部地址",
                set(j.get("answers", [])) == {"10.20.0.11", "10.20.0.12"},
                str(j.get("answers")),
            )
            rec.check("正常查址: 本地链路耗时 < 1s", dt < 1.0, f"wall={dt:.3f}s api={j.get('elapsed_seconds')}")

            # ------------------------------------------------- 2. cache hit
            print("\n[2] cache hit")
            q_before = (await auth_stats())["queries_received"]
            resp = await client.get("/v1/a/print.campus.local", params={"timeout": 2})
            j = resp.json()
            q_after = (await auth_stats())["queries_received"]
            rec.check(
                "第二次查询: source=cache",
                j.get("source") == "cache" and j.get("result") == "ok",
                json.dumps({k: j.get(k) for k in ("source", "ttl_remaining_seconds", "age_seconds")}, ensure_ascii=False),
            )
            rec.check(
                "缓存命中不向权威端发查询",
                q_after == q_before,
                f"auth queries {q_before} -> {q_after}",
            )
            rec.check(
                "缓存 TTL 剩余接近 60s",
                55.0 < float(j.get("ttl_remaining_seconds") or 0) <= 60.0,
                f"ttl_remaining={j.get('ttl_remaining_seconds')}",
            )

            # ------------------------------------------------- 3. TTL expiry
            print("\n[3] TTL expiry re-query")
            resp = await client.get("/v1/a/ttlshort.campus.local", params={"timeout": 2})
            j = resp.json()
            rec.check("短 TTL 域名首次为权威应答", j.get("source") == "authoritative", j.get("source"))
            await asyncio.sleep(1.3)  # ttl=1
            q_before = (await auth_stats())["queries_received"]
            resp = await client.get("/v1/a/ttlshort.campus.local", params={"timeout": 2})
            j = resp.json()
            q_after = (await auth_stats())["queries_received"]
            rec.check(
                "TTL 过期后重新向权威端查询",
                j.get("source") == "authoritative" and q_after == q_before + 1,
                f"source={j.get('source')} auth {q_before}->{q_after}",
            )

            # ------------------------------------ 4/5. stale fallback + refresh
            print("\n[4/5] stale fallback and late cache refresh")
            d_late = "late.refresh.campus.local"
            resp = await client.get(f"/v1/a/{d_late}", params={"timeout": 3})
            j1 = resp.json()
            rec.check(
                "延迟域名预置查询成功（权威延迟 1.2s）",
                j1.get("source") == "authoritative" and j1.get("answers") == ["10.30.0.7"],
                f"elapsed={j1.get('elapsed_seconds')} source={j1.get('source')}",
            )
            await asyncio.sleep(1.3)  # let ttl=1 expire (~0.3s+ stale)

            t0 = time.monotonic()
            resp = await client.get(f"/v1/a/{d_late}", params={"timeout": 0.4})
            dt = time.monotonic() - t0
            j2 = resp.json()
            rec.check(
                "超时后使用过期 ≤30s 地址: source=stale_fallback",
                j2.get("result") == "ok"
                and j2.get("source") == "stale_fallback"
                and j2.get("answers") == ["10.30.0.7"],
                json.dumps({k: j2.get(k) for k in ("result", "source", "reason", "stale_age_seconds", "elapsed_seconds")}, ensure_ascii=False),
            )
            rec.check(
                "陈旧年龄在 (0, 30] 秒窗口内",
                0.0 < float(j2.get("stale_age_seconds") or -1) <= 30.0,
                f"stale_age={j2.get('stale_age_seconds')}",
            )
            rec.check(
                "本次调用按 0.4s 超时返回（各自计时）",
                0.35 <= dt < 0.95,
                f"wall={dt:.3f}s",
            )

            refreshed = await wait_stat("late_cache_refreshes", 1, timeout=4.0)
            rec.check("超时后的晚到有效回包刷新了缓存计数", refreshed)
            payload = await cache_json()
            entry = cache_entry(payload, d_late)
            rec.check(
                "晚到回包已重写缓存且年龄很小",
                entry is not None and entry["age_seconds"] < 0.8 and not entry["expired"],
                json.dumps(entry, ensure_ascii=False) if entry else "missing",
            )
            resp = await client.get(f"/v1/a/{d_late}", params={"timeout": 2})
            j3 = resp.json()
            rec.check(
                "缓存被晚到回包刷新后，新查询为缓存命中",
                j3.get("source") == "cache",
                f"source={j3.get('source')} elapsed={j3.get('elapsed_seconds')}",
            )

            # ------------------------------------ 6. timeout, no stale, late caches
            print("\n[6] pure timeout without stale entry; late reply caches")
            d_to = "timeout.only.campus.local"
            t0 = time.monotonic()
            resp = await client.get(f"/v1/a/{d_to}", params={"timeout": 0.4})
            dt = time.monotonic() - t0
            j = resp.json()
            rec.check(
                "无缓存可回退时返回 timeout 失败原因",
                j.get("result") == "timeout" and j.get("reason") == "dns_timeout"
                and j.get("source") is None and j.get("answers") == [],
                json.dumps({k: j.get(k) for k in ("result", "reason", "source", "message")}, ensure_ascii=False),
            )
            rec.check("纯超时调用耗时约 0.4s", 0.35 <= dt < 0.95, f"wall={dt:.3f}s")

            deadline = time.monotonic() + 4.0
            cached = None
            while time.monotonic() < deadline:
                payload = await cache_json()
                cached = cache_entry(payload, d_to)
                if cached is not None:
                    break
                await asyncio.sleep(0.1)
            rec.check(
                "超时后晚到的有效回包仍写入缓存",
                cached is not None and cached["addresses"] == ["10.60.0.5"],
                json.dumps(cached, ensure_ascii=False) if cached else "not cached",
            )
            resp = await client.get(f"/v1/a/{d_to}", params={"timeout": 2})
            j = resp.json()
            rec.check("晚到回包入缓存后查询命中 cache", j.get("source") == "cache", j.get("source"))

            # ------------------------------------ 7. concurrent independent timers
            print("\n[7] concurrent calls with independent timeouts")
            d_conc = "concurrent.campus.local"

            async def timed_get(timeout: float) -> tuple[float, dict[str, Any]]:
                t0 = time.monotonic()
                r = await client.get(f"/v1/a/{d_conc}", params={"timeout": timeout})
                return time.monotonic() - t0, r.json()

            (e0, jc0), (e1, jc1), (e2, jc2) = await asyncio.gather(
                timed_get(0.35), timed_get(0.7), timed_get(2.0)
            )
            rec.check(
                "并发短超时 #1 (0.35s) 超时且无地址",
                jc0.get("result") == "timeout" and jc0.get("answers") == [],
                f"elapsed={e0:.3f} result={jc0.get('result')}",
            )
            rec.check("#1 实际等待在 0.30~0.95s", 0.30 <= e0 < 0.95, f"elapsed={e0:.3f}")
            rec.check(
                "并发中超时 #2 (0.7s) 超时且无地址",
                jc1.get("result") == "timeout" and jc1.get("answers") == [],
                f"elapsed={e1:.3f} result={jc1.get('result')}",
            )
            rec.check("#2 实际等待在 0.60~1.35s", 0.60 <= e1 < 1.35, f"elapsed={e1:.3f}")
            rec.check(
                "并发长超时 #3 (2.0s) 收到权威应答",
                jc2.get("result") == "ok" and jc2.get("source") == "authoritative"
                and jc2.get("answers") == ["10.40.0.9"],
                f"elapsed={e2:.3f} source={jc2.get('source')}",
            )
            rec.check("#3 在权威延迟 ~1.0s 后返回", 0.9 <= e2 < 2.4, f"elapsed={e2:.3f}")
            rec.check(
                "两个并发超时各自计时（耗时差≈0.35s）",
                abs((e1 - e0) - 0.35) < 0.35,
                f"e1-e0={e1 - e0:.3f}s",
            )

            # ------------------------------------ 8. NXDOMAIN clears cache
            print("\n[8] NXDOMAIN clears cached addresses")
            payload = await cache_json()
            rec.check("撤名前 print 域名在缓存中（前文命中过）",
                      cache_entry(payload, "print.campus.local") is not None)
            rev = await client.post("/admin/revoke/print.campus.local")
            rec.check(
                "协同撤名返回 epoch=1 且权威 webhook 投递成功",
                rev.status_code == 200 and rev.json().get("epoch") == 1
                and rev.json().get("auth", {}).get("webhook", {}).get("delivered") is True,
                json.dumps(rev.json(), ensure_ascii=False)[:400],
            )
            payload = await cache_json()
            rec.check("撤名后缓存地址被清除",
                      cache_entry(payload, "print.campus.local") is None)
            resp = await client.get("/v1/a/print.campus.local", params={"timeout": 2})
            j = resp.json()
            rec.check(
                "撤名后查询得到 NXDOMAIN（source=authoritative）",
                j.get("result") == "nxdomain" and j.get("source") == "authoritative"
                and j.get("reason") == "nxdomain" and j.get("answers") == [],
                json.dumps(j, ensure_ascii=False),
            )
            payload = await cache_json()
            rec.check("NXDOMAIN 后缓存仍无该域名",
                      cache_entry(payload, "print.campus.local") is None)
            rcode, ips = await asyncio.to_thread(
                dns_a_query_sync, "print.campus.local", dns_port
            )
            rec.check("直连 UDP 权威端对撤名域名返回 rcode=3", rcode == 3 and ips == [],
                      f"rcode={rcode} ips={ips}")

            # ----------------------------- 9a. revoke + in-flight, caller timed out
            print("\n[9a] revocation with delayed old answer in flight (caller times out)")
            d_ri = "revoke.inflight.campus.local"
            await client.delete(f"/admin/cache/{d_ri}")
            q_task = asyncio.create_task(
                client.get(f"/v1/a/{d_ri}", params={"timeout": 0.8})
            )
            await asyncio.sleep(0.4)
            state = (await client.get("/admin/auth/state")).json()
            inflight = state["stats"]["delayed_in_flight"]
            rec.check(
                "撤名确认前权威端已有延迟旧回包在途",
                inflight >= 1,
                f"delayed_in_flight={inflight} scheduled={state['stats']['delayed_scheduled']}",
            )
            rev_resp = await client.post(f"/admin/revoke/{d_ri}")
            rev_json = rev_resp.json()
            rec.check("协同撤名确认（epoch=1）", rev_resp.status_code == 200 and rev_json.get("epoch") == 1,
                      json.dumps(rev_json, ensure_ascii=False)[:300])

            q_resp = await q_task
            jq = q_resp.json()
            rec.check(
                "原调用在 0.8s 超时且未拿到旧地址",
                jq.get("result") == "timeout" and jq.get("reason") == "dns_timeout"
                and jq.get("answers") == [],
                json.dumps({k: jq.get(k) for k in ("result", "reason", "answers", "elapsed_seconds")}, ensure_ascii=False),
            )

            # Old packet was scheduled at query receipt +2.2s; wait for arrival.
            await asyncio.sleep(2.3)
            payload = await cache_json()
            entry = cache_entry(payload, d_ri)
            rec.check(
                "晚到旧地址未被缓存（纪元围栏丢弃）",
                entry is None,
                f"cache entry={json.dumps(entry, ensure_ascii=False) if entry else 'absent'}",
            )
            rec.check(
                "围栏丢弃计数 >= 1",
                payload.get("stats", {}).get("fenced_drops", 0) >= 1,
                f"fenced_drops={payload.get('stats', {}).get('fenced_drops')}",
            )
            # Old address must never surface via a later query: delay is reset,
            # authoritative now answers NXDOMAIN.
            await client.post("/admin/auth/delay",
                              json={"domain": d_ri, "seconds": 0})
            resp = await client.get(f"/v1/a/{d_ri}", params={"timeout": 2})
            j = resp.json()
            rec.check(
                "撤名后新查询为 NXDOMAIN，旧地址 10.50.0.31 不再返回",
                j.get("result") == "nxdomain" and j.get("answers") == [],
                json.dumps(j, ensure_ascii=False),
            )
            rcode, ips = await asyncio.to_thread(dns_a_query_sync, d_ri, dns_port)
            rec.check("UDP 直查撤名域名 rcode=3", rcode == 3 and ips == [], f"rcode={rcode}")

            # ----------------------------- 9b. revoke + in-flight, caller waiting
            print("\n[9b] revocation while caller still waits for delayed answer")
            d_rw = "revoke.waiting.campus.local"
            await client.delete(f"/admin/cache/{d_rw}")
            t0 = time.monotonic()
            q_task2 = asyncio.create_task(
                client.get(f"/v1/a/{d_rw}", params={"timeout": 3.0})
            )
            await asyncio.sleep(0.4)
            rev2 = await client.post(f"/admin/revoke/{d_rw}")
            rec.check("第二个在途场景撤名确认 epoch=1",
                      rev2.status_code == 200 and rev2.json().get("epoch") == 1)
            q2_resp = await q_task2
            dt2 = time.monotonic() - t0
            j2 = q2_resp.json()
            rec.check(
                "仍在等待的调用收到 revoked 失败而非旧地址",
                j2.get("result") == "revoked" and j2.get("reason") == "domain_revoked"
                and j2.get("answers") == [],
                json.dumps({k: j2.get(k) for k in ("result", "reason", "answers", "elapsed_seconds", "message")}, ensure_ascii=False),
            )
            rec.check("旧回包在约 1.2s 延迟后到达并被围栏", 0.9 < dt2 < 2.2, f"wall={dt2:.3f}s")
            payload = await cache_json()
            rec.check(
                "等待中围栏路径同样不写缓存",
                cache_entry(payload, d_rw) is None
                and payload.get("stats", {}).get("fenced_while_waiting", 0) >= 1,
                f"entry={cache_entry(payload, d_rw)} "
                f"fenced_while_waiting={payload.get('stats', {}).get('fenced_while_waiting')}",
            )

            # ------------------------------------------------- 10. validation / UI
            print("\n[10] validation and demo page")
            r = await client.get("/v1/a/has%20space.local")
            rec.check("非法域名(空格) -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.post("/v1/query",
                                  json={"domain": "print.campus.local", "timeout": 0.01})
            rec.check("timeout 低于下限 -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.post("/v1/query",
                                   json={"domain": "bad domain!!", "timeout": 1})
            rec.check("非法域名 POST -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.get("/healthz")
            rec.check("/healthz 200", r.status_code == 200 and r.json().get("status") == "ok")
            r = await client.get("/demo")
            rec.check("/demo 演示页可访问且含中文标题",
                      r.status_code == 200 and "园区打印代理" in r.text,
                      f"status={r.status_code} bytes={len(r.content)}")

            # ============================================== 11. listing checks
            print("\n[11] listing verification （上架核查）")
            gw_url = {name: f"http://127.0.0.1:{gateway_ports[name]}" for name in GATEWAYS}

            async def gw_stats(name: str) -> dict[str, Any]:
                async with httpx.AsyncClient(timeout=3.0) as raw:
                    return (await raw.get(f"{gw_url[name]}/admin/state")).json()["stats"]

            async def listing(domain: str, queue: str, timeout: float) -> dict[str, Any]:
                resp = await client.post(
                    "/v1/listing/check",
                    json={"domain": domain, "queue": queue, "timeout": timeout},
                )
                assert resp.status_code == 200, resp.text
                return resp.json()

            def by_addr(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
                return {c["address"]: c for c in payload["checks"]}

            # ---- 11a. every gateway has the queue -> listable
            print("\n[11a] 全部网关确认有此队列 -> 可上架")
            j = await listing("multi.gw.campus.local", "a4-mono", 5.0)
            rec.check(
                "可上架: result=listable 且 listable=true",
                j.get("result") == "listable" and j.get("listable") is True,
                json.dumps({k: j.get(k) for k in ("result", "message", "elapsed_seconds")}, ensure_ascii=False),
            )
            checks = by_addr(j)
            rec.check(
                "逐地址均为 has_queue（10.20.0.11/12）",
                set(checks) == {"10.20.0.11", "10.20.0.12"}
                and all(c["status"] == "has_queue" for c in checks.values()),
                json.dumps(j.get("summary"), ensure_ascii=False),
            )
            rec.check(
                "查址来源为权威应答（首次）",
                j.get("resolve", {}).get("source") == "authoritative",
                f"source={j.get('resolve', {}).get('source')}",
            )
            j = await listing("multi.gw.campus.local", "a4-mono", 5.0)
            rec.check(
                "第二次核查查址命中未过期缓存",
                j.get("resolve", {}).get("source") == "cache" and j.get("listable") is True,
                f"source={j.get('resolve', {}).get('source')}",
            )

            # ---- 11b. queue mismatch on one gateway -> not listable
            print("\n[11b] 队列错配：一台网关清单缺少此队列 -> 不可上架")
            j = await listing("multi.gw.campus.local", "a4-color", 5.0)
            checks = by_addr(j)
            rec.check(
                "队列错配: result=not_listable 且 listable=false",
                j.get("result") == "not_listable" and j.get("listable") is False,
                json.dumps({k: j.get(k) for k in ("result", "message")}, ensure_ascii=False),
            )
            rec.check(
                "gateway-a 有此队列 / gateway-b 清单缺少此队列",
                checks["10.20.0.11"]["status"] == "has_queue"
                and checks["10.20.0.12"]["status"] == "missing_queue"
                and checks["10.20.0.12"]["reason"] == "queue_not_in_list",
                json.dumps([{k: c[k] for k in ("address", "status", "reason")} for c in j["checks"]],
                           ensure_ascii=False),
            )
            rec.check(
                "错配地址报告网关实际返回的队列清单",
                checks["10.20.0.12"]["queues"] == ["a4-mono", "labels"]
                and checks["10.20.0.12"]["queue_found"] is False,
                f"queues={checks['10.20.0.12'].get('queues')}",
            )

            # ---- 11c. address without preset gateway -> unverified
            print("\n[11c] 无预设网关的地址 -> 未核实")
            j = await listing("unknown.gw.campus.local", "a4-mono", 5.0)
            checks = by_addr(j)
            rec.check(
                "未预设网关地址: unverified / gateway_not_preset，整体不可上架",
                j.get("listable") is False
                and checks["10.99.0.1"]["status"] == "unverified"
                and checks["10.99.0.1"]["reason"] == "gateway_not_preset"
                and checks["10.20.0.11"]["status"] == "has_queue",
                json.dumps([{k: c[k] for k in ("address", "status", "reason")} for c in j["checks"]],
                           ensure_ascii=False),
            )

            # ---- 11d. resolve inside budget; stale fallback refused
            print("\n[11d] 查址只用未过期缓存或权威应答（拒绝陈旧回退）")
            d_stale = "stale.only.campus.local"
            warm = await client.get(f"/v1/a/{d_stale}", params={"timeout": 3})
            rec.check("预置查询成功（权威延迟 1.5s）",
                      warm.json().get("source") == "authoritative", warm.json().get("source"))
            await asyncio.sleep(1.3)  # ttl=1 expires; entry now stale ~0.3s (<=30s window)
            a_before = (await gw_stats("gateway-a"))["queue_list_requests"]
            t0 = time.monotonic()
            j = await listing(d_stale, "a4-mono", 0.4)
            dt = time.monotonic() - t0
            rec.check(
                "查址超时 -> resolve_failed / dns_timeout，无逐地址结果",
                j.get("result") == "resolve_failed" and j.get("listable") is False
                and j.get("resolve", {}).get("reason") == "dns_timeout"
                and j.get("checks") == [],
                json.dumps({k: j.get(k) for k in ("result", "resolve", "message")}, ensure_ascii=False)[:300],
            )
            rec.check("查址失败按 0.4s 预算返回", 0.35 <= dt < 1.0, f"wall={dt:.3f}s")
            a_after = (await gw_stats("gateway-a"))["queue_list_requests"]
            rec.check("查址失败时不接触任何网关", a_after == a_before,
                      f"gateway-a requests {a_before} -> {a_after}")
            # Contrast: the plain query API MAY use the same stale entry.
            resp = await client.get(f"/v1/a/{d_stale}", params={"timeout": 0.4})
            jq = resp.json()
            rec.check(
                "对照：普通查询接口在同一时刻允许 stale_fallback",
                jq.get("source") == "stale_fallback" and jq.get("answers") == ["10.20.0.11"],
                f"source={jq.get('source')} stale_age={jq.get('stale_age_seconds')}",
            )

            # ---- 11e. concurrent checks: independent budgets + single-flight
            print("\n[11e] 并发核查各自计时 + 同一网关单请求在途")
            d_slow = "slow.gw.campus.local"
            t0 = time.monotonic()
            short_task = asyncio.create_task(listing(d_slow, "a4-mono", 1.0))
            long_task = asyncio.create_task(listing(d_slow, "a4-mono", 6.0))
            j_short, j_long = await asyncio.gather(short_task, long_task)
            total = time.monotonic() - t0

            checks = by_addr(j_short)
            rec.check(
                "短请求(1.0s)到期: 快网关已核实、慢网关未核实(check_timeout)",
                j_short.get("listable") is False
                and checks["10.20.0.11"]["status"] == "has_queue"
                and checks["10.20.0.21"]["status"] == "unverified"
                and checks["10.20.0.21"]["reason"] == "check_timeout",
                json.dumps([{k: c[k] for k in ("address", "status", "reason")} for c in j_short["checks"]],
                           ensure_ascii=False),
            )
            rec.check(
                "短请求按自己的 1.0s 预算返回",
                0.9 <= j_short.get("elapsed_seconds", 0) < 1.9,
                f"elapsed={j_short.get('elapsed_seconds')}",
            )
            rec.check(
                "长请求(6.0s)等到共享抓取结果：两网关均确认 -> 可上架",
                j_long.get("result") == "listable" and j_long.get("listable") is True
                and all(c["status"] == "has_queue" for c in j_long["checks"]),
                json.dumps({k: j_long.get(k) for k in ("result", "elapsed_seconds", "summary")},
                           ensure_ascii=False),
            )
            rec.check(
                "长请求在慢网关 2.5s 延迟后返回（短请求结束未取消共享抓取）",
                2.3 <= j_long.get("elapsed_seconds", 0) < 4.5 and total < 5.0,
                f"elapsed={j_long.get('elapsed_seconds')} total={total:.3f}",
            )
            c_stats = await gw_stats("gateway-c")
            rec.check(
                "慢网关全程只收到 1 个清单请求且最大并发为 1（单请求在途）",
                c_stats["queue_list_requests"] == 1 and c_stats["max_concurrent"] == 1,
                f"stats={c_stats}",
            )
            gw_view = (await client.get("/admin/gateways")).json()
            rec.check(
                "代理统计：共享抓取与调用方超时计数正确",
                gw_view["stats"]["fetches_shared"] >= 1
                and gw_view["stats"]["caller_timeouts"] >= 1
                and gw_view["listing_stats"]["listing_checks"] >= 7,
                json.dumps({**gw_view["stats"], **gw_view["listing_stats"]}, ensure_ascii=False),
            )

            # ---- 11f. listing validation
            print("\n[11f] 上架核查参数校验")
            r = await client.post("/v1/listing/check",
                                  json={"domain": "multi.gw.campus.local", "queue": "bad queue!",
                                        "timeout": 1})
            rec.check("非法队列名 -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.post("/v1/listing/check",
                                  json={"domain": "multi.gw.campus.local", "timeout": 1})
            rec.check("缺少队列名 -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.post("/v1/listing/check",
                                  json={"domain": "bad domain!!", "queue": "a4", "timeout": 1})
            rec.check("非法域名 -> 422", r.status_code == 422, f"status={r.status_code}")

    finally:
        print("\n== shutting down services")
        for proc in (proxy_proc, auth_proc, *gateway_procs):
            proc.terminate()
        deadline = time.monotonic() + 8
        for proc in (proxy_proc, auth_proc, *gateway_procs):
            remaining = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                proc.kill()
        print(f"== logs preserved at {log_dir}")

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "python": sys.version.split()[0],
        "ports": {"dns_udp": dns_port, "auth_admin": auth_admin_port, "proxy": proxy_port,
                  "gateways": gateway_ports},
        "log_dir": str(log_dir),
        "passed": rec.passed,
        "failed": rec.failed,
        "total": rec.passed + rec.failed,
        "checks": rec.checks,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n== report written to {REPORT_PATH}")
    print(f"== SUMMARY: {rec.passed} passed, {rec.failed} failed "
          f"({rec.passed + rec.failed} checks)")
    return 0 if rec.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
