# SPDX-License-Identifier: Apache-2.0
import pytest
from fastapi.testclient import TestClient

from openwaf import audit
from openwaf.api import create_app

TOKEN = "test-token-0123456789abcdef"
H = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def client(basic_config):
    return TestClient(create_app(TOKEN, basic_config))


def test_token_required():
    with pytest.raises(ValueError):
        create_app("", None)
    with pytest.raises(ValueError):
        create_app("short", None)


def test_auth(client):
    assert client.get("/healthz").status_code == 200
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/api/status", headers={"Authorization": TOKEN}).status_code == 401
    r = client.get("/api/status", headers=H)
    assert r.status_code == 200 and r.json()["mode"] == "block"
    assert client.get("/docs").status_code == 404


def test_read_endpoints(client):
    assert client.get("/api/config", headers=H).json()["sites"]["monitor.example.com"]["mode"] == "monitor"
    assert client.post("/api/validate", headers=H, json={"yaml": "mode: x"}).json()["ok"] is False
    assert client.post("/api/validate", headers=H).json()["ok"] is True
    assert client.get("/api/sites", headers=H).json()["global_mode"] == "block"
    assert client.get("/api/logs", headers=H).json() == {"events": []}
    assert client.get("/api/explain/203.0.113.1", headers=H).json()["type"] == "ip"


def test_changes(client, basic_config, watcher):
    r = client.put("/api/sites/shop.example.com", headers=H, json={"mode": "monitor"})
    assert r.status_code == 200 and r.json()["apply"]["result"] == "reloaded"
    assert client.post("/api/ip/block", headers=H, json={"ip": "203.0.113.0/24"}).status_code == 200
    assert client.delete("/api/ip/block", params={"ip": "203.0.113.0/24"}, headers=H).status_code == 200
    assert client.delete("/api/ip/block", headers=H).status_code == 422  # the entry is required
    assert client.delete("/api/ip/block/203.0.113.0/24", headers=H).status_code in (404, 405)  # no path form
    assert client.post("/api/ip/block", headers=H, json={"ip": "x"}).status_code == 409
    assert client.post("/api/ip/other", headers=H, json={"ip": "203.0.113.1"}).status_code == 422
    assert (
        client.post("/api/exclusions", headers=H, json={"rules": "913100", "site": "shop.example.com"}).status_code
        == 200
    )
    assert client.delete("/api/exclusions/0", headers=H).status_code == 200
    r = client.put(
        "/api/custom-rules", headers=H, json={"rules": 'SecRule ARGS "@rx x" "id:10003,phase:2,deny,nonsense_action"'}
    )
    assert r.status_code == 409 and r.json()["apply"]["rolled_back"]
    assert client.put("/api/mode", headers=H, json={"mode": "monitor"}).json()["ok"]
    assert client.delete("/api/sites/shop.example.com", headers=H).status_code == 200
    trail = audit.tail(basic_config.audit_trail)
    assert {t["interface"] for t in trail} == {"api"} and len(trail) == 9
    assert all(TOKEN not in str(t) for t in trail)
