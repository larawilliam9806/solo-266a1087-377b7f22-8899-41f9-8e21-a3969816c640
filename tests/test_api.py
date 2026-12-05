"""HTTP-layer smoke tests for the FastAPI app (no external services needed).

The DNS client binds an ephemeral UDP socket on lifespan startup but never sends
a packet in these tests; the auth admin client is lazy.
"""

from __future__ import annotations

import os

os.environ.setdefault("AUTH_DNS_HOST", "127.0.0.1")
os.environ.setdefault("AUTH_DNS_PORT", "5353")
os.environ.setdefault("AUTH_ADMIN_URL", "http://127.0.0.1:8081")

from fastapi.testclient import TestClient  # noqa: E402

from app.proxy.main import app  # noqa: E402


def test_healthz_reports_service():
    with TestClient(app) as client:
        r = client.get("/healthz")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["stale_window_seconds"] == 30


def test_demo_page_served():
    with TestClient(app) as client:
        r = client.get("/demo")
        assert r.status_code == 200
        assert "园区打印代理" in r.text
        assert "scenarioRevokeInFlight" in r.text


def test_query_validation_errors():
    with TestClient(app) as client:
        r = client.post("/v1/query", json={"domain": "bad domain!!", "timeout": 1})
        assert r.status_code == 422

        r = client.post("/v1/query", json={"domain": "print.campus.local", "timeout": 0.01})
        assert r.status_code == 422

        r = client.get("/v1/a/has%20space.local")
        assert r.status_code == 422


def test_cache_admin_endpoint_shape():
    with TestClient(app) as client:
        r = client.get("/admin/cache")
        assert r.status_code == 200
        body = r.json()
        assert "entries" in body and "epochs" in body and "stats" in body
        assert body["entries"] == []
        assert body["stats"]["http_queries"] == 0


def test_listing_check_validation():
    with TestClient(app) as client:
        r = client.post("/v1/listing/check",
                        json={"domain": "bad domain!!", "queue": "a4", "timeout": 1})
        assert r.status_code == 422
        r = client.post("/v1/listing/check",
                        json={"domain": "print.campus.local", "queue": "bad queue!", "timeout": 1})
        assert r.status_code == 422
        r = client.post("/v1/listing/check",
                        json={"domain": "print.campus.local", "queue": "a4", "timeout": 0.01})
        assert r.status_code == 422
        r = client.post("/v1/listing/check",
                        json={"domain": "print.campus.local", "timeout": 1})
        assert r.status_code == 422  # queue is required


def test_gateways_admin_endpoint_shape():
    with TestClient(app) as client:
        r = client.get("/admin/gateways")
        assert r.status_code == 200
        body = r.json()
        assert body["gateways"] == {}  # no GATEWAY_MAP in the test env
        assert body["in_flight"] == []
        assert "fetches_started" in body["stats"]
        assert body["listing_stats"]["listing_checks"] == 0
