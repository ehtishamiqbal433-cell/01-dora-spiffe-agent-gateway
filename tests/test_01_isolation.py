from fastapi.testclient import TestClient
from gateway.agent_gateway import app

client = TestClient(app)


def test_healthz():
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["module"] == "NI-01"


def test_blocks_cross_tenant_under_120ms():
    r = client.post("/v1/gateway/authorize", json={
        "spiffe_id": "spiffe://eu-bank.dora/ns/ai-coding/sa/coding-agent-01",
        "target_tenant_id": "external-attacker-tenant",
        "tool_name": "bigquery.tables.get",
        "entra_roles_in_token": [],
    })
    body = r.json()
    assert body["allowed"] is False
    assert body["reason"] == "BLOCKED_CROSS_TENANT_PAB_VIOLATION"
    assert body["latency_ms"] < 120.0
    assert len(body["dora_audit_sha256"]) == 64


def test_blocks_inherited_global_admin():
    r = client.post("/v1/gateway/authorize", json={
        "spiffe_id": "spiffe://eu-bank.dora/ns/ai-coding/sa/coding-agent-01",
        "target_tenant_id": "eu-bank-tenant-001",
        "tool_name": "bigquery.tables.get",
        "entra_roles_in_token": ["Global Administrator"],
    })
    body = r.json()
    assert body["allowed"] is False
    assert "BLOCKED_HUMAN_PRIVILEGE_INHERITANCE" in body["reason"]
    assert body["latency_ms"] < 120.0


def test_allows_valid_spiffe_within_pab():
    r = client.post("/v1/gateway/authorize", json={
        "spiffe_id": "spiffe://eu-bank.dora/ns/ai-coding/sa/coding-agent-01",
        "target_tenant_id": "eu-bank-tenant-001",
        "tool_name": "bigquery.tables.get",
        "entra_roles_in_token": [],
    })
    body = r.json()
    assert body["allowed"] is True
    assert body["reason"] == "ALLOWED_WITHIN_PAB"
    assert body["latency_ms"] < 120.0
