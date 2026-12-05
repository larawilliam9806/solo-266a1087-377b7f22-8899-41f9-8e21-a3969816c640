# 园区打印代理 · DNS A 记录查询 + 上架核查服务（FastAPI + dnslib）

面向园区打印代理场景的 A 记录查询与上架核查系统：一个 **FastAPI 查询/核查接口** + 一个可**延迟应答、可撤销域名**的本地 **dnslib UDP 权威端** + 三台**样例打印网关**。实现 TTL 缓存、按调用独立计时的最长等候时间、超时后 30 秒内过期地址回退、超时后晚到有效回包仍刷新缓存、NXDOMAIN 清缓存、**撤名纪元围栏**（撤名确认前发出、晚到的旧地址既不返回也不入缓存），以及**上架核查**：一个打印域名解析出的多台网关逐台直连核实队列清单，同一网关同时只允许一个检查请求在途，全部地址确认有此队列才提示可上架。

---

## 1. 需求与实现对照

| 需求 | 实现位置 | 状态 |
|---|---|---|
| FastAPI + dnslib 查询接口，请求可给“最长等候时间” | `app/proxy/main.py`（`POST /v1/query`、`GET /v1/a/{domain}?timeout=`）；`app/proxy/resolver.py` 用 `asyncio.wait_for(shield(...), timeout)` 按调用计时 | ✅ 实测 |
| 本地 UDP 权威端，能延迟应答 | `app/auth_dns/server.py` 的 `AuthDnsProtocol`；每域/全局延迟，回包在收包时**快照构建**、`loop.call_later` 延迟发出；管理面 `POST /admin/delay` | ✅ 实测（1.0/1.2/2.2s 延迟） |
| 权威端能撤销域名 | `ZoneState.revoke()` 删 A 记录并立 NXDOMAIN 墓碑；`POST /admin/domains/{name}/revoke`；撤名后新查询 rcode=3 | ✅ 实测（直连 UDP 与 HTTP 两路） |
| 缓存未过 TTL 直接答复 | `app/proxy/cache.py` `get_fresh()`；命中返回 `source="cache"`，不发 DNS | ✅ 实测（权威收包计数差值 0） |
| 否则向权威端查询 | `Resolver.query()` 缓存 miss/过期/`refresh=true` 时经 `DnsUdpClient` 发 UDP A 查询 | ✅ |
| 等到本次超时，才可用过期不超过 30 秒的地址 | 陈旧回退只在 `TimeoutError` 分支调用 `cache.get_stale(window=30)`；窗口常量 `STALE_WINDOW_SECONDS=30`（可环境变量覆盖）；边界单测 29.99/30/30.01s | ✅ 实测 stale_age≈0.7s + 边界单测 |
| 并发调用各自计时 | 每次 HTTP 请求独立 `wait_for`、独立 txid/`PendingQuery`；共享一个 UDP socket 读循环 | ✅ 实测 0.356/0.707/1.007s 三个并发调用 |
| 调用超时后，有效回包仍可刷新缓存 | `wait_for(shield(pending.future))`：超时只放弃等待，reader 仍收包并执行 `_ingest()` 写缓存；`pending.timed_out` 标记计入 `late_cache_refreshes` | ✅ 实测（刷新后 age≈0.03s，随后 cache 命中） |
| 收到 NXDOMAIN 清掉该域名缓存地址 | `_ingest()` 遇 rcode=3 即 `cache.evict()` | ✅ 实测 |
| 撤名确认前发出的查询，晚收到旧地址不能再返回或缓存 | 每域单调**撤名纪元 epoch**：发查询时记录 epoch；撤名（协同接口或权威 webhook）递增纪元并清缓存；回包入站时 epoch 不一致即 `fenced_drops`，不写缓存；若调用仍在等待则返回 `result="revoked"` | ✅ 两条路径均实测（超时后晚到丢弃 + 等待中收到 revoked） |
| 返回地址或失败原因，并标明权威应答/缓存命中/超时回退 | 统一响应 `result` + `source`（`authoritative`/`cache`/`stale_fallback`/`null`）+ `reason`（`nxdomain`/`dns_timeout`/`domain_revoked`/…）+ 中文 `message` | ✅ |
| **上架核查 API：域名 + 队列名 + 整轮等待上限** | `POST /v1/listing/check`（`app/proxy/main.py`）+ `app/proxy/listing.py`；整轮预算 = 查址 + 逐网关核实共用，`timeout` 0.05–30s | ✅ 实测 |
| **查址占用整轮预算，只用未过期缓存或权威应答，取不到地址报查址失败** | `ListingService.check()` 调 `Resolver.query(..., allow_stale=False)`（`resolver.py` 新增参数，禁用 30s 陈旧回退）；失败返回 `result="resolve_failed"` 且 `checks=[]` | ✅ 实测（对照：普通查询接口同一时刻允许 stale_fallback） |
| **按 A 记录直连预设本地网关，读取实际返回的队列清单** | `app/proxy/gateways.py` `GatewayRegistry`（`GATEWAY_MAP` 预设 IP→网关 URL）+ `GatewayChecker` 直连 `GET {gw}/queues`；未预设的地址报 `unverified/gateway_not_preset` | ✅ 实测 |
| **逐地址报告有此队列/清单缺少/未核实并注明原因** | 每地址 `status=has_queue/missing_queue/unverified` + `reason`（`queue_not_in_list`/`gateway_not_preset`/`check_timeout`/`gateway_unreachable`/…）+ 网关实际 `queues` 清单 + 中文 `message` | ✅ 实测 |
| **全部地址确认有此队列才提示可上架** | `listable = all(has_queue)`；`result=listable/not_listable/resolve_failed` + `summary` 计数 | ✅ 实测 |
| **同一网关同时只允许一个检查请求在途** | `GatewayChecker._inflight`：每网关最多一个共享抓取任务，后到调用方**附着**到同一在途抓取；网关侧 `max_concurrent` 计数实测恒为 1 | ✅ 实测（慢网关 3 次演示均 max_concurrent=1） |
| **并发核查各自计时，到期带回已核实结果，其余标未核实** | 每个核查调用独立 `deadline`；每地址 `wait_for(shield(共享任务), 剩余预算)`；到期未完成的地址 `unverified/check_timeout`，已核实的照常返回 | ✅ 实测（短请求 1.002s 返回：快网关 has_queue + 慢网关 check_timeout） |
| **短请求结束后，仍在等待同一网关的长请求可继续核查** | `shield` 解耦等待与抓取：短请求超时只放弃自己的等待，共享抓取继续；长请求附着同一任务拿到结果 | ✅ 实测（长请求 2.507s 返回 listable；慢网关全程只收 1 次请求） |
| Docker Compose 可启动的服务 + 样例网关 + API 演示 | `Dockerfile`（单镜像三角色）、`docker-compose.yml`（auth-dns + print-proxy + gateway-a/b/c，健康检查、UDP 5353 映射 15353）、`app/proxy/static/demo.html` 交互演示页（含上架核查面板）、`scripts/demo.sh`、`scripts/selftest.py` | ✅ 文件齐备；Compose 未在本沙箱实际执行（无 docker 守护进程，见 §8）；本地等价栈实测通过 |
| 交付前核对、自测队列错配和并发超时、写清结果 | `tests/`（22 项）、`scripts/selftest.py`（72 项，连跑两次全过，含 11b 队列错配与 11e 并发超时专项）、本文件 §7 | ✅ |

---

## 2. 架构与关键时序

```
                         Docker Compose / 本地进程
┌───────────────────────────────┐        UDP 5353 (容器内)      ┌──────────────────────────────┐
│  print-proxy (FastAPI/uvicorn) │  A query (txid, epoch=N)      │  auth-dns (dnslib + asyncio)  │
│  :8080                         │ ───────────────────────────▶ │  UDP :5353                    │
│                                │                               │  ZoneState: A/TTL/delay/revoked│
│  GET /v1/a/{d}?timeout=        │  delayed A reply (snapshot)   │  回包收包时构建并快照，        │
│  POST /v1/query                │ ◀───────────────────────────  │  call_later(delay) 后发出     │
│  POST /v1/listing/check        │                               │                               │
│  /demo (HTML)                  │  HTTP admin :8081             │  FastAPI admin :8081         │
│  /admin/cache /admin/revoke/*  │ ───────────────────────────▶ │  PUT domains / POST delay /  │
│  /admin/gateways               │                               │  POST revoke → webhook 代理   │
│  /admin/auth/* (透传)          │  HTTP :9000 (容器间)          └──────────────────────────────┘
│  /internal/revoked/{d} (webhook)│ ◀───────────────────────────
│                                │   revoke 结果(含 webhook 状态)│
│  DnsCache(TTL+30s stale)       │                              ┌──────────────────────────────┐
│  RevocationRegistry(epoch)     │  GET /queues（每网关单请求在途)│  gateway-a/b/c (样例打印网关) │
│  DnsUdpClient(单 socket 读循环, │ ───────────────────────────▶ │  :9000 QUEUES=... 可配延迟     │
│   txid→PendingQuery)           │  GatewayChecker 共享抓取      │  /queues /admin/config/state  │
│  GatewayRegistry(GATEWAY_MAP)  │ ◀─────────────────────────── │  返回实际队列清单              │
│  GatewayChecker(single-flight) │   {"gateway","queues":[...]}  └──────────────────────────────┘
│  ListingService(整轮预算编排)   │
└───────────────────────────────┘
```

**缓存/超时决策（每次调用独立）**

1. 缓存新鲜（`now < fetched_at + ttl`）→ 直接 `cache` 返回，不产生 DNS 报文。
2. 否则生成 txid、记录当前撤名纪元，发出 A 查询，`await wait_for(shield(pending.future), timeout)`。
3. 正常收到当前纪元的 A 回包 → reader 先写缓存，调用返回 `authoritative`。
4. 本次超时 → 标记 `pending.timed_out`；**此时才**查 30 秒陈旧窗口：有 → `stale_fallback`；没有 → `timeout / dns_timeout`。
5. 超时后回包迟到：reader 照常处理——当前纪元有效 A 记录仍刷新缓存（计数 `late_cache_refreshes`）。
6. NXDOMAIN → 清缓存，调用得到 `nxdomain`。

**撤名围栏（epoch fence）时序**（自测场景 9a/9b）

```
t=0.0s  客户端发 Q（timeout=0.8 或 3.0），代理记录 epoch=0，UDP 发往权威端
        权威端收包时旧记录存在 → 构建旧地址回包并快照，调度 t=2.2s（或 1.2s）发送
t≈0.4s  调用 POST /admin/revoke/<d>
          代理 → 权威 POST /admin/domains/<d>/revoke（删记录、立 NXDOMAIN 墓碑）
          权威 → 代理 POST /internal/revoked/<d>（webhook）
          代理 epoch 0→1、清空缓存；撤名确认返回
t≈0.8s  9a：0.8s 调用超时 → 返回 timeout、无地址（等待被 shield，pending 保留）
t≈1.2s  9b：旧回包到达，调用仍在等待 → epoch 不符 → 丢弃 → 返回 revoked、无地址
t≈2.2s  9a：旧回包到达 reader → epoch 不符 → fenced_drops++，不写缓存
之后    新查询 → 权威 NXDOMAIN（延迟清零后立即），缓存始终无旧地址
```

权威端的延迟回包在**收包时刻快照**，因此撤名不会取消已调度的旧回包——这正是“撤名时仍有回包在途”的真实模拟；围栏责任在代理侧的纪元比对。撤名有两条等价入口：代理协同接口（推荐，Demo/自测使用）与直接调权威管理面（权威会 webhook 通知代理建立同样的围栏；webhook 失败不影响权威撤名，代理协同接口在 webhook 未送达时会本地补建纪元）。

**上架核查决策（每次调用一个整轮预算）**

1. `deadline = 开始 + timeout`；查址先用剩余预算调 `Resolver.query(allow_stale=False)`：
   新鲜缓存 → `cache`；否则发权威查询；**超时/NXDOMAIN/撤名都直接 `resolve_failed`**，
   不触碰 30 秒陈旧窗口，也不接触任何网关。
2. 拿到地址集合后，所有地址**并发**核实：地址在 `GATEWAY_MAP` 无预设网关 →
   `unverified/gateway_not_preset`；否则经 `GatewayChecker` 直连该网关 `GET /queues`。
3. **每网关单请求在途**：第一个需要某网关的调用方创建共享抓取任务，其余调用方附着
   （`fetches_shared` 计数）；抓取自身的 HTTP 上限为 `GATEWAY_FETCH_TIMEOUT_SECONDS`
   （默认 10s），不属于任何单个调用方的预算。
4. 每个调用方用 `wait_for(shield(共享任务), 自己的剩余预算)` 等待：预算到期只放弃等待
   （该地址记 `unverified/check_timeout`），共享抓取继续——**短请求结束后，仍在等待
   同一网关的长请求可继续核查**并拿到结果。
5. 网关应答后按队列名判定 `has_queue` / `missing_queue`（附网关实际清单）；
   连接失败/超时/应答非法记 `unverified`（`gateway_unreachable`/`gateway_timeout`/
   `gateway_bad_response`）。**全部地址 `has_queue` 才 `listable=true`**。

并发核查时序（自测场景 11e，慢网关应答延迟 2.5s）：

```
t=0.0s   短请求(timeout=1.0) 与长请求(timeout=6.0) 同时核查 slow.gw.campus.local
         两者查址（权威/缓存）→ [10.20.0.11 快网关, 10.20.0.21 慢网关]
         快网关抓取立即完成；慢网关由先到的调用方创建共享抓取（仅 1 个在途）
t=1.0s   短请求预算到期 → 返回 not_listable：快网关 has_queue、慢网关 unverified/check_timeout
         （shield 保护下的共享抓取不受影响的继续）
t=2.5s   慢网关应答 → 长请求两个地址均 has_queue → 返回 listable
         慢网关侧计数：queue_list_requests=1，max_concurrent=1
```

---

## 3. 目录结构

```
.
├── Dockerfile                     # 单镜像，compose 用不同 command 跑三种角色
├── docker-compose.yml             # auth-dns(UDP 5353+admin 8081) + print-proxy(8080) + gateway-a/b/c(9000)
├── requirements.txt               # 运行时依赖（版本已在 Python 3.11 实测锁定）
├── requirements-dev.txt           # pytest / pytest-asyncio / PyYAML
├── pytest.ini
├── examples/zone.json             # 种子区：查询演示 6 域 + 上架核查演示 3 域
├── app/
│   ├── auth_dns/
│   │   ├── state.py               # ZoneState：记录、TTL、延迟、撤名墓碑、计数
│   │   └── server.py              # dnslib UDP 协议（延迟快照发送）+ FastAPI 管理面 + webhook
│   ├── gateway/
│   │   └── server.py              # 样例打印网关：/queues 实际清单、可配延迟、并发计数、/admin/config
│   └── proxy/
│       ├── main.py                # FastAPI 路由、生命周期、CORS、异常处理
│       ├── resolver.py            # 缓存策略/独立超时/陈旧回退(可禁)/围栏/统计
│       ├── listing.py             # 上架核查编排：整轮预算、逐地址并发核实、可上架判定
│       ├── gateways.py            # 预设网关注册表 + 每网关单请求在途的共享抓取器
│       ├── dns_client.py          # asyncio UDP 客户端：单读循环 + txid 分发 + shield 友好
│       ├── cache.py               # TTL 缓存 + 30s 陈旧窗口 + 快照
│       ├── epochs.py              # 撤名纪元注册表
│       ├── admin_client.py        # 权威管理面 httpx 客户端
│       ├── schemas.py             # 请求模型与校验边界（含上架核查请求）
│       ├── validation.py          # 域名/IP 校验
│       └── static/demo.html       # 交互式 API 演示页（查询/上架核查/一键场景/缓存与区状态/控制）
├── scripts/
│   ├── selftest.py                # 端到端自测：拉起真实子进程（含 3 台网关），72 项断言，输出 JSON 报告
│   └── demo.sh                    # curl 演示（curl|docker|selftest 三种模式，含上架核查编排）
├── tests/
│   ├── test_core.py               # 缓存边界 + 围栏/迟到刷新/NXDOMAIN 单测（FakeClient）
│   ├── test_listing.py            # 上架核查单测：单请求在途/短超时让位长请求/错配/拒用陈旧
│   └── test_api.py                # TestClient：健康检查/演示页/422/缓存与网关管理面结构
└── reports/selftest-report.json   # 最近一次 selftest 机器可读报告（生成产物，gitignore）
```

---

## 4. 快速开始

### 4.1 Docker Compose（推荐）

```bash
docker compose up -d --build
# 等待 5 个服务的 healthcheck 通过（约 10~20s）：auth-dns / print-proxy / gateway-a/b/c
docker compose ps

# 交互式演示页（含上架核查面板）
open http://localhost:8080/demo        # 或 http://localhost:8080/

# 命令行 curl 编排演示（健康检查→正常查址→缓存→超时回退→撤名在途→NXDOMAIN→上架核查 7 步）
./scripts/demo.sh curl                 # 默认 PROXY_URL=http://127.0.0.1:8080
# 或一条命令完成 compose 启动 + 演示：
./scripts/demo.sh docker

# 直接对权威 UDP 端做 dig（宿主机映射 15353 -> 容器 5353/udp）
dig @127.0.0.1 -p 15353 print.campus.local A
dig @127.0.0.1 -p 15353 revoke.inflight.campus.local A   # 撤名后 status: NXDOMAIN

# 直接看样例网关的队列清单
curl -s http://localhost:8080/admin/gateways | python3 -m json.tool   # 代理视角的映射与统计
docker compose exec gateway-a curl -s http://127.0.0.1:9000/queues    # 网关实际清单

docker compose logs -f print-proxy auth-dns gateway-a gateway-b gateway-c
docker compose down
```

端口：代理 API/演示页 **8080**；权威管理面 **8081**；权威 DNS UDP 容器内 5353，宿主机 **15353/udp**；
三台样例网关容器内 9000（不映射宿主机，仅供代理直连；`GATEWAY_MAP` 已按容器名预置）。

### 4.2 本地裸跑（无 Docker，已在本环境实测）

需要 Python 3.11+（开发验证用 3.11.2）：

```bash
python3 -m venv .venv && source .venv/bin/activate   # 若系统无 ensurepip 见下方说明
pip install -r requirements.txt
pip install -r requirements-dev.txt                  # 仅跑测试需要

# 一键端到端自测：自动选空闲端口拉起 auth + 3 台网关 + uvicorn 子进程并跑完 72 项检查
python scripts/selftest.py
# 报告：reports/selftest-report.json；服务日志在脚本打印的临时目录

# 或手动起服务（每个一个终端）：
ZONE_FILE=$PWD/examples/zone.json \
PROXY_INTERNAL_URL=http://127.0.0.1:8080 \
python -m app.auth_dns.server &

GATEWAY_NAME=gateway-a QUEUES="a4-color,a4-mono,a3-mono" PORT=9001 python -m app.gateway.server &
GATEWAY_NAME=gateway-b QUEUES="a4-mono,labels"           PORT=9002 python -m app.gateway.server &
GATEWAY_NAME=gateway-c QUEUES="a4-mono" RESPONSE_DELAY_SECONDS=2.5 PORT=9003 python -m app.gateway.server &

AUTH_DNS_HOST=127.0.0.1 AUTH_DNS_PORT=5353 \
AUTH_ADMIN_URL=http://127.0.0.1:8081 \
GATEWAY_MAP='{"10.20.0.11":"http://127.0.0.1:9001","10.20.0.12":"http://127.0.0.1:9002","10.20.0.21":"http://127.0.0.1:9003"}' \
uvicorn app.proxy.main:app --host 127.0.0.1 --port 8080

./scripts/demo.sh curl
pytest -q
```

环境变量：`AUTH_DNS_HOST/PORT`（代理找权威 UDP）、`AUTH_ADMIN_URL`（代理找权威管理面）、
`STALE_WINDOW_SECONDS`（默认 30）、`GATEWAY_MAP`（预设本地网关：JSON 对象或
`ip=url,ip=url`，缺省为空——未预设的地址核查结果为 `unverified/gateway_not_preset`）、
`GATEWAY_FETCH_TIMEOUT_SECONDS`（共享抓取自身上限，默认 10，不属于任何单次调用预算）；
权威端 `DNS_HOST/DNS_PORT`、`ADMIN_HOST/ADMIN_PORT`、`ZONE_FILE`、`DEFAULT_DELAY`、
`PROXY_INTERNAL_URL`（撤名 webhook 回代理地址）；网关 `GATEWAY_NAME`、`QUEUES`、
`RESPONSE_DELAY_SECONDS`、`HOST/PORT`。

> 无 pip/ensurepip 的精简 Debian 环境（本交付沙箱即是）：可 `apt install python3-venv python3-pip`，
> 或 `python3 -m venv /tmp/pp-venv --without-pip` 后用官方 `get-pip.py` 引导，再
> `/tmp/pp-venv/bin/pip install -r requirements.txt -r requirements-dev.txt`。
> 本 README §7 的全部实测均在该 venv（Python 3.11.2）中完成。

---

## 5. API 说明

### 5.1 查询 A 记录

`GET /v1/a/{domain}?timeout=2.0&refresh=false`

`POST /v1/query`

```json
// request
{ "domain": "print.campus.local", "timeout": 2.0, "refresh": false }
```

`timeout`：**本次调用**的最长等候秒数，范围 0.05–30，默认 2.0；并发请求各自独立计时。
`refresh=true`：跳过新鲜缓存强制向权威查询（超时语义与陈旧回退规则不变）。

响应（成功示例，缓存命中）：

```json
{
  "domain": "print.campus.local",
  "result": "ok",                 // ok | nxdomain | timeout | revoked | error
  "source": "cache",             // authoritative | cache | stale_fallback | null
  "answers": ["10.20.0.11", "10.20.0.12"],
  "reason": null,                // dns_timeout | nxdomain | domain_revoked | stale_after_timeout | ...
  "message": "缓存未过 TTL，直接答复",
  "timeout_seconds": 2.0,
  "elapsed_seconds": 0.007,
  "ttl": 30,
  "ttl_remaining_seconds": 29.993,
  "age_seconds": 0.007,
  "stale_age_seconds": null,
  "epoch": 0
}
```

超时回退示例：`result=ok, source=stale_fallback, answers=[...], stale_age_seconds=0.706`，
`message` 注明使用了过期多久（≤30s）的地址。

失败示例（无陈旧可用）：

```json
{ "domain": "timeout.only.campus.local", "result": "timeout", "source": null,
  "answers": [], "reason": "dns_timeout",
  "message": "权威端在 0.40s 内未应答，且没有过期不超过 30s 的缓存地址可回退",
  "elapsed_seconds": 0.403 }
```

撤名围栏（调用仍在等待时旧回包到达）：`result="revoked", reason="domain_revoked", answers=[]`。

参数非法返回 HTTP 422（域名正则、IP、timeout 边界）。交互式文档：`http://localhost:8080/docs`（OpenAPI 已核对，13 个路径全部注册）。

### 5.2 上架核查（一个域名 → 多台网关）

`POST /v1/listing/check`

```json
// request
{ "domain": "multi.gw.campus.local", "queue": "a4-mono", "timeout": 5.0 }
```

- `domain`：打印域名；其 A 记录集合可能指向多台网关，**逐台**核实。
- `queue`：要核查的队列名（字母/数字开头，可含 `. _ -`，≤128）。
- `timeout`：**整轮核查**的最长等待上限（0.05–30，默认 5.0）；查址与逐网关核实共用该预算，
  并发核查各自计时。

语义要点：

1. **查址占用整轮预算**，且只用**未过期缓存**或**权威应答**（本接口禁用查询接口的 30s
   陈旧回退）；取不到地址 → `result="resolve_failed"`，`checks=[]`，不接触任何网关。
2. 每个 A 记录**直连预设的本地网关**（`GATEWAY_MAP`），读取网关**实际返回**的队列清单；
   地址无预设网关 → 该地址 `unverified/gateway_not_preset`。
3. 逐地址报告：`has_queue`（清单有此队列）/ `missing_queue`（清单缺少，附实际清单）/
   `unverified`（未核实，`reason` 注明 `check_timeout`/`gateway_unreachable`/
   `gateway_timeout`/`gateway_bad_response`/`gateway_not_preset`/`budget_exhausted`）。
4. **同一网关同时只允许一个检查请求在途**：并发核查附着到同一共享抓取；某个调用方
   预算到期只放弃自己的等待（该地址记 `check_timeout`），共享抓取继续，仍在等待的
   长请求可继续核查。
5. **全部地址都确认有此队列** → `result="listable"`、`listable=true`；否则 `not_listable`。

响应（可上架示例）：

```json
{
  "domain": "multi.gw.campus.local",
  "queue": "a4-mono",
  "result": "listable",            // listable | not_listable | resolve_failed
  "listable": true,
  "message": "全部 2 台网关均确认存在队列「a4-mono」，可上架",
  "timeout_seconds": 5.0,
  "elapsed_seconds": 0.0104,
  "resolve": { "result": "ok", "source": "authoritative",
               "addresses": ["10.20.0.11", "10.20.0.12"], "reason": null,
               "elapsed_seconds": 0.0008 },
  "checks": [
    { "address": "10.20.0.11", "status": "has_queue", "reason": null,
      "gateway": "http://gateway-a:9000", "queue_found": true,
      "queues": ["a4-color", "a4-mono", "a3-mono"], "elapsed_seconds": 0.0094,
      "message": "网关实际清单包含队列「a4-mono」" },
    { "address": "10.20.0.12", "status": "has_queue", "reason": null,
      "gateway": "http://gateway-b:9000", "queue_found": true,
      "queues": ["a4-mono", "labels"], "elapsed_seconds": 0.0094,
      "message": "网关实际清单包含队列「a4-mono」" }
  ],
  "summary": { "total": 2, "has_queue": 2, "missing_queue": 0, "unverified": 0 }
}
```

队列错配示例（`a4-color` 只有 gateway-a 有）：`result="not_listable"`，
`10.20.0.12` 的 `status="missing_queue"`、`reason="queue_not_in_list"`、
`queues=["a4-mono","labels"]`（网关实际清单）。

并发超时示例（slow.gw，短请求 1.0s）：`10.20.0.21` 的 `status="unverified"`、
`reason="check_timeout"`，`elapsed_seconds≈1.0`；同一时刻的长请求（6.0s）在慢网关
2.5s 应答后返回 `listable`，慢网关全程只收到 1 次清单请求。

查址失败示例：`{"result": "resolve_failed", "listable": false,
"resolve": {"result": "timeout", "reason": "dns_timeout", ...}, "checks": []}`。

### 5.3 运维与控制接口（代理 :8080）

| 方法/路径 | 作用 |
|---|---|
| `GET /healthz` | 代理健康、陈旧窗口、上游地址、预设网关数 |
| `GET /admin/cache` | 缓存条目（年龄/剩余 TTL/陈旧年龄）、撤名 epoch 表、全部计数、在途 DNS 数 |
| `DELETE /admin/cache/{domain}` | 手动清一条缓存 |
| `GET /admin/gateways` | 预设网关映射、在途抓取、抓取/核查统计（`fetches_started/fetches_shared/caller_timeouts/listing_*`） |
| `POST /admin/revoke/{domain}` | **推荐撤名入口**：协同权威撤名 + 代理纪元递增 + 清缓存；返回 epoch 与权威/webhook 结果 |
| `POST /internal/revoked/{domain}` | 权威端撤名 webhook（内部）：建围栏 + 清缓存 |
| `GET /admin/auth/state` | 透传权威区状态与计数（收包/实发/延迟在途/NXDOMAIN 等） |
| `PUT|POST /admin/auth/domains/{domain}` | 写入/更新 A 记录 `{addresses, ttl, delay?}`（delay 为该域应答延迟秒） |
| `POST /admin/auth/domains/{domain}/revoke` | 纯透传权威撤名（权威会尝试 webhook） |
| `POST /admin/auth/delay` | `{domain?, seconds}` 设置全局或单域延迟 |
| `POST /admin/auth/reset` | 重置权威区与计数 |

权威管理面也直接暴露在 **:8081**（`/admin/health`、`/admin/state` 等同构），UDP DNS 在 **:5353**（compose 宿主机映射 15353）。

样例网关（`app.gateway.server`，容器内 :9000）：`GET /queues` 返回实际队列清单（可配
`RESPONSE_DELAY_SECONDS` 延迟）；`GET /admin/state` 含 `queue_list_requests` 与
`max_concurrent`（用于验证代理的单请求在途）；`PUT /admin/config` 运行期改清单/延迟。

### 5.4 演示域名（`examples/zone.json`）

| 域名 | A 记录 | TTL | 延迟 | 用途 |
|---|---|---|---|---|
| `print.campus.local` | 10.20.0.11/12 | 30 | 0 | 正常查址、缓存命中、NXDOMAIN 清缓存 |
| `ttlshort.campus.local` | 10.20.0.99 | 2 | 0 | TTL 过期重查（自测用 1s TTL 播种） |
| `slow.print.campus.local` | 10.20.0.21 | 10 | 1.8 | 慢应答 |
| `late.refresh.campus.local` | 10.30.0.7 | 1 | 1.2 | 超时回退 + 晚到刷新 |
| `concurrent.campus.local` | 10.40.0.9 | 60 | 1.0 | 并发独立计时 |
| `revoke.inflight.campus.local` | 10.50.0.31 | 60 | 2.2 | 撤名时旧回包在途（超时路径） |
| `multi.gw.campus.local` | 10.20.0.11/12 | 30 | 0 | 上架核查：两台快网关（a4-color 仅 gateway-a 有 → 错配演示） |
| `slow.gw.campus.local` | 10.20.0.11/21 | 30 | 0 | 上架核查：一快一慢（gateway-c 应答 2.5s → 并发超时演示） |
| `unknown.gw.campus.local` | 10.20.0.11, 10.99.0.1 | 30 | 0 | 上架核查：10.99.0.1 无预设网关 → 未核实演示 |

样例网关预置队列：gateway-a（10.20.0.11）`a4-color,a4-mono,a3-mono`；
gateway-b（10.20.0.12）`a4-mono,labels`；gateway-c（10.20.0.21）`a4-mono`（延迟 2.5s）。

---

## 6. 自测与演示怎么跑

- **`python scripts/selftest.py`**：自包含端到端测试。自动用空闲端口启动 `app.auth_dns.server`、
  **三台 `app.gateway.server`** 与 `uvicorn app.proxy.main:app` 共 5 个**真实交付进程**，
  用真实 UDP/HTTP 跑完 11 组共 72 项断言（含上架核查的可上架/队列错配/未预设网关/
  拒用陈旧回退/并发超时与单请求在途），控制台彩色 PASS/FAIL，写
  `reports/selftest-report.json`，全部通过退出码 0。
- **`pytest -q`**：22 项快速测试（缓存 30s 边界、围栏两种时序、迟到刷新、NXDOMAIN 驱逐、
  新鲜缓存短路、上架核查编排与单请求在途、TestClient API 校验/演示页/网关管理面）。
- **`./scripts/demo.sh docker`**：Compose 起栈后执行 curl 编排；**`./scripts/demo.sh curl`**
  对已运行栈演示；浏览器打开 `/demo` 可点按查询与**上架核查**（含“并发：短1s + 长6s”
  一键场景），页面内有实时日志、来源徽标、逐地址核查表、缓存/区状态/网关映射表和控制表单。

---

## 7. 实测结果（本环境真实执行记录）

环境：Linux 6.8 / Python 3.11.2（venv），依赖 fastapi 0.165.1、uvicorn 0.55.0、dnslib 0.9.26、
httpx 0.29.0、pytest 9.2.0。沙箱内**无 docker/podman 二进制与守护进程**，故 Compose 未实际 `up`；
但 compose YAML 已用 PyYAML 解析校验，且三个容器命令（`python -m app.auth_dns.server`、
`python -m uvicorn app.proxy.main:app`、`python -m app.gateway.server`）均以相同解释器/参数
在本机真实启动并通过全部场景（含 GATEWAY_MAP 指向 127.0.0.1 网关的等价栈）。

### 7.1 单元/API 测试

```
$ pytest -q
......................                                               [100%]
22 passed, 2 warnings in 3.17s
```

（warning 仅为 pytest-asyncio 循环作用域与 Starlette 对 httpx TestClient 的弃用提示，不影响结果。）
新增上架核查单测覆盖：GATEWAY_MAP 两种格式解析、单请求在途共享抓取、短调用超时后长调用
继续、未预设网关不拨号、可上架/队列错配/查址失败（拒用陈旧缓存）、并发各自计时。

### 7.2 端到端自测（连续两次，结果一致）

```
$ python scripts/selftest.py
== SUMMARY: 72 passed, 0 failed (72 checks)
$ python scripts/selftest.py
== SUMMARY: 72 passed, 0 failed (72 checks)
```

查询子系统实测数据与上一版一致（正常查址/缓存命中零上游/TTL 过期重查/超时回退
stale_age≈0.7s/晚到刷新/纯超时/并发 0.356/0.707/1.007s/NXDOMAIN 清缓存/撤名在途两条路径，
完整见 `reports/selftest-report.json`）。**上架核查新增实测**：

- **可上架（11a）**：`multi.gw + a4-mono` → `result=listable`，两地址均 `has_queue`，
  API 耗时 0.0071s；首次查址 `authoritative`，第二次核查查址 `cache`（未过期缓存）。
- **队列错配（11b）**：`multi.gw + a4-color` → `not_listable`；10.20.0.11 `has_queue`，
  10.20.0.12 `missing_queue/queue_not_in_list` 且报告网关实际清单 `["a4-mono","labels"]`。
- **未预设网关（11c）**：`unknown.gw` 的 10.99.0.1 → `unverified/gateway_not_preset`，
  整体不可上架；该地址不产生任何网关流量。
- **查址拒用陈旧（11d）**：`stale.only`（TTL=1，权威延迟 1.5s）预置后等 1.3s（过期约 0.3s），
  以 0.4s 整轮上限核查 → `resolve_failed/dns_timeout`（墙钟 0.405s），`checks=[]`，
  gateway-a 请求计数前后不变（未接触网关）；**对照**：普通查询接口同一时刻对同一域名
  返回 `stale_fallback`（stale_age=1.183s）——证明陈旧回退只对查询接口开放。
- **并发超时 + 单请求在途（11e）**：`slow.gw` 同时发 1.0s 短请求与 6.0s 长请求。
  短请求 1.002s 返回 `not_listable`：快网关 `has_queue`、慢网关 `unverified/check_timeout`；
  长请求 2.507s 返回 `listable`（两网关均确认）。慢网关 gateway-c 自身计数
  `queue_list_requests=1`、`max_concurrent=1`——两个并发调用共享了同一次抓取，
  且短请求超时没有取消它。代理侧 `fetches_shared=2`、`caller_timeouts=1`。
- **校验（11f）**：非法队列名/缺队列名/非法域名均 422。

### 7.3 `scripts/demo.sh curl` 对默认端口栈（8080/8081/5353 + 网关 9001/9002/9003）实测

完整跑通（退出码 0）。查询演示序列与上一版一致（正常查址→缓存命中→stale_fallback→
晚到刷新→撤名在途围栏→NXDOMAIN）；**上架核查演示序列**：

```
7a multi.gw + a4-mono     result=listable（两网关均 has_queue，查址 authoritative）
7b multi.gw + a4-color    result=not_listable（gateway-b missing_queue，附实际清单）
7c unknown.gw + a4-mono   10.99.0.1 unverified/gateway_not_preset
7d slow.gw 并发 1s+6s     短请求 1.001s：慢网关 check_timeout；长请求 2.507s：listable
                          gateway-c max_concurrent=1（三次演示跑累计 3 次抓取，并发恒 1）
```

交付前核对：`bash -n scripts/demo.sh` 通过；`python -m compileall app scripts tests` 通过；
`docker-compose.yml` YAML 解析通过且含 5 个服务；演示页内联 JS 通过 `node --check`，
15 个 onclick 处理函数全部有定义；`/openapi.json` 含全部 13 个路径。

---

## 8. 已实现清单与未完成项 / 限制

### 已实现

- 完整可运行的多服务系统（FastAPI 代理 + dnslib UDP 权威 + 三台样例打印网关），单镜像三角色，
  Docker Compose 含健康检查、依赖顺序、UDP 端口映射、种子区挂载、GATEWAY_MAP 预置与重启策略。
- 全部要求的缓存/超时/陈旧回退/晚到刷新/NXDOMAIN 驱逐/撤名纪元围栏语义，且围栏同时覆盖
  “调用已超时”和“调用仍在等待”两条路径；撤名支持代理协同入口与权威直撤 + webhook 两种触发。
- 按调用独立超时与真实并发（asyncio 单 loop、txid 分发、shield 解耦等待与收包）。
- **上架核查**：整轮预算内查址（只用未过期缓存或权威应答，禁用陈旧回退）→ 逐地址并发直连
  预设网关读取实际队列清单 → 逐地址 has_queue/missing_queue/unverified + 原因 → 全部确认才
  可上架；每网关单请求在途的共享抓取，短请求到期让位、长请求继续；并发核查各自计时。
- 结构化响应（结果码 + 来源标签 + 原因 + 耗时/TTL/陈旧年龄/纪元 + 逐地址清单与状态）、
  OpenAPI/Swagger、交互式中文演示页（含上架核查面板与并发场景按钮）、curl 编排脚本、
  72 项端到端自测、22 项 pytest 与 JSON 报告。
- 输入校验（域名形态、IP、队列名、timeout/TTL/延迟范围）、CORS、日志、未捕获异常 JSON 化。

### 未完成 / 已知限制（如实说明）

1. **本沙箱没有 Docker/Compose 可执行程序与守护进程**，因此 `docker compose build/up`
   未在本机实际执行；已通过 YAML 校验、依赖安装（同版本 requirements）和逐条运行容器内启动命令
   （`python -m app.auth_dns.server`、`uvicorn app.proxy.main:app`、`python -m app.gateway.server`）
   等价验证。在有 Docker 的环境首次 `docker compose up -d --build` 需联网拉
   `python:3.12-slim` 与 PyPI 依赖。
2. 仅实现 **A 记录**（任务范围）；AAAA/其他 qtype 返回 NOERROR 空答，未做完整 DNS 区传输、
   DNSSEC、EDNS/大报文与 TCP DNS。
3. 状态为**内存态**：重启后区数据由 `examples/zone.json` 重新种子，运行期通过管理面写入的记录、
   缓存、撤名纪元与网关统计不持久化（演示用途；生产需接持久化/配置中心）。
4. 管理接口、网关接口与内部 webhook **无鉴权/TLS**，且 Compose 把 8081 与 15353/udp、8080
   映射到宿主机；仅限可信演示网络，生产应加认证、网络隔离与 HTTPS。
5. 未做 uvicorn 多 worker 部署（多进程下缓存/纪元/在途抓取不共享）；当前为单 worker asyncio，
   与自测/Compose 配置一致。
6. 延迟调度基于 `loop.call_later` 的软定时，高负载下实际发送会有轻微抖动（实测误差毫秒级）；
   自测断言均留了宽容差。
7. 网关清单**不做结果缓存**：每次核查（或每个共享在途抓取）都实读网关，保证“实际返回的
   清单”语义；高并发下靠单请求在途合并压力，未实现更复杂的限速/熔断。
8. 未编写基于真实浏览器的自动化 UI 测试；演示页通过 JS 语法检查、处理函数绑定核对，
   其后端调用序列由 selftest/demo.sh 等价覆盖。

---

## 9. 复现实验的最短路径

```bash
# 有 Docker：
docker compose up -d --build && ./scripts/demo.sh curl
# 无 Docker（本环境验证方式）：
python -m pip install -r requirements.txt   # 建议先建 venv
python scripts/selftest.py                  # 期望：72 passed, 0 failed
pytest -q                                   # 期望：22 passed
```
