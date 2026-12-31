import hashlib
import re
from pathlib import Path
import sys
from fastapi.testclient import TestClient
from gateway.agent_gateway import GatewayDecision, app
from gateway.ledger_bridge import build_mldsa_ledger_payload

client = TestClient(app)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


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
        "request_nonce": "nonce-001",
    })
    body = r.json()
    assert body["allowed"] is False
    assert body["reason"] == "BLOCKED_CROSS_TENANT_PAB_VIOLATION"
    assert body["within_sla"] is True
    assert body["latency_ms"] < 120.0
    assert len(body["dora_audit_sha256"]) == 64


def test_blocks_case_normalized_global_admin():
    r = client.post("/v1/gateway/authorize", json={
        "spiffe_id": "spiffe://eu-bank.dora/ns/ai-coding/sa/coding-agent-01",
        "target_tenant_id": "eu-bank-tenant-001",
        "tool_name": "bigquery.tables.get",
        "entra_roles_in_token": ["  global administrator "],
        "request_nonce": "nonce-002",
    })
    body = r.json()
    assert body["allowed"] is False
    assert body["reason"] == "BLOCKED_HUMAN_PRIVILEGE_INHERITANCE:global administrator"


def test_blocks_invalid_spiffe_and_disallowed_tool():
    bad_spiffe = client.post("/v1/gateway/authorize", json={
        "spiffe_id": "spiffe://rogue.domain/ns/default/sa/agent",
        "target_tenant_id": "eu-bank-tenant-001",
        "tool_name": "bigquery.tables.get",
    })
    assert bad_spiffe.json()["reason"] == "BLOCKED_INVALID_SPIFFE_SVID"

    bad_tool = client.post("/v1/gateway/authorize", json={
        "spiffe_id": "spiffe://eu-bank.dora/ns/ai-coding/sa/coding-agent-01",
        "target_tenant_id": "eu-bank-tenant-001",
        "tool_name": "iam.roles.create",
    })
    assert bad_tool.json()["reason"] == "BLOCKED_DISALLOWED_TOOL:iam.roles.create"


def test_allows_valid_spiffe_and_deterministic_receipt():
    payload = {
        "spiffe_id": "spiffe://eu-bank.dora/ns/ai-coding/sa/coding-agent-01",
        "target_tenant_id": "eu-bank-tenant-001",
        "tool_name": "bigquery.tables.get",
        "entra_roles_in_token": [],
        "payload_preview": "SELECT 1",
        "request_nonce": "nonce-003",
    }
    r1 = client.post("/v1/gateway/authorize", json=payload).json()
    r2 = client.post("/v1/gateway/authorize", json=payload).json()
    assert r1["allowed"] is True
    assert r1["reason"] == "ALLOWED_WITHIN_PAB"
    assert r1["dora_audit_sha256"] == r2["dora_audit_sha256"]


def test_ledger_bridge_matches_ni04_schema():
    decision = GatewayDecision(
        allowed=True,
        reason="ALLOWED_WITHIN_PAB",
        latency_ms=4.25,
        within_sla=True,
        receipt_version="dora-art12-receipt-v1",
        dora_audit_sha256="a" * 64,
    )
    pk_material = b"mldsa-65-public-key-fixture"
    sig_b64 = "bWwtZHNhLTY1LXNpZ25hdHVyZS1maXh0dXJlLTAwMQ=="

    envelope = build_mldsa_ledger_payload(
        decision=decision,
        prev_entry_sha3_256="0" * 64,
        signature_b64=sig_b64,
        public_key_material=pk_material,
    )

    required_keys = {
        "ledger_id",
        "prev_entry_sha3_256",
        "actor_id",
        "event_type",
        "payload",
        "signature_algorithm",
        "signature_b64",
        "public_key_fingerprint_sha3_256",
    }
    assert required_keys.issubset(envelope.keys())
    assert envelope["ledger_id"]
    assert HEX64_RE.match(envelope["prev_entry_sha3_256"])
    assert envelope["signature_algorithm"] in {"ML-DSA-65", "ML-DSA-87"}
    assert HEX64_RE.match(envelope["public_key_fingerprint_sha3_256"])
    assert envelope["public_key_fingerprint_sha3_256"] == hashlib.sha3_256(pk_material).hexdigest()
    assert envelope["payload"]["dora_audit_sha256"] == decision.dora_audit_sha256

    ni04_repo = Path("/workspaces/04-post-quantum-mldsa-ledgers")
    if ni04_repo.exists():
        sys.path.insert(0, str(ni04_repo))
        try:
            from ledger.mldsa_ledger import LedgerEntryRequest

            parsed = LedgerEntryRequest(**envelope)
            assert parsed.signature_algorithm == "ML-DSA-65"
        finally:
            sys.path.remove(str(ni04_repo))
