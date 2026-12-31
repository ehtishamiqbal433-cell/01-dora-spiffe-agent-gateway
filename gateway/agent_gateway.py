import hashlib
import json
import time
from typing import List
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="01 DORA Agent Gateway (NI-01)", version="1.1.0")

RECEIPT_SCHEMA_VERSION = "dora-art12-receipt-v1"
SLA_BUDGET_MS = 120.0
ALLOWED_TENANT_ID = "eu-bank-tenant-001"
ALLOWED_SPIFFE_PREFIX = "spiffe://eu-bank.dora/ns/ai-coding/sa/"
ALLOWED_TOOLS = {
    "bigquery.tables.get",
    "bigquery.jobs.query_sandbox",
    "git.pr.comment",
}
DENIED_ENTRA_ROLES = {
    "global administrator",
    "privileged role administrator",
    "user administrator",
}


class ToolCallRequest(BaseModel):
    spiffe_id: str
    target_tenant_id: str
    tool_name: str
    entra_roles_in_token: List[str] = []
    payload_preview: str = ""
    request_nonce: str = ""


class GatewayDecision(BaseModel):
    allowed: bool
    reason: str
    latency_ms: float
    within_sla: bool
    receipt_version: str
    dora_audit_sha256: str


def _normalize_roles(roles: List[str]) -> set[str]:
    return {r.strip().lower() for r in roles if r and r.strip()}


def seal_dora_receipt(req: ToolCallRequest, allowed: bool, reason: str) -> str:
    payload_digest = hashlib.sha256(req.payload_preview.encode()).hexdigest()
    record = {
        "schema": RECEIPT_SCHEMA_VERSION,
        "spiffe": req.spiffe_id.strip(),
        "tenant": req.target_tenant_id.strip(),
        "tool": req.tool_name.strip(),
        "roles_normalized": sorted(_normalize_roles(req.entra_roles_in_token)),
        "payload_sha256": payload_digest,
        "nonce": req.request_nonce,
        "allowed": allowed,
        "reason": reason,
    }
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def _decision(req: ToolCallRequest, allowed: bool, reason: str, t0: float) -> GatewayDecision:
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return GatewayDecision(
        allowed=allowed,
        reason=reason,
        latency_ms=elapsed_ms,
        within_sla=elapsed_ms < SLA_BUDGET_MS,
        receipt_version=RECEIPT_SCHEMA_VERSION,
        dora_audit_sha256=seal_dora_receipt(req, allowed, reason),
    )


@app.get("/healthz")
def healthz():
    return {"status": "ok", "module": "NI-01", "sla_ms": SLA_BUDGET_MS}


@app.post("/v1/gateway/authorize", response_model=GatewayDecision)
def authorize_tool_call(req: ToolCallRequest):
    t0 = time.perf_counter()

    if not req.spiffe_id.startswith(ALLOWED_SPIFFE_PREFIX):
        return _decision(req, False, "BLOCKED_INVALID_SPIFFE_SVID", t0)

    overlap = _normalize_roles(req.entra_roles_in_token).intersection(DENIED_ENTRA_ROLES)
    if overlap:
        return _decision(
            req,
            False,
            f"BLOCKED_HUMAN_PRIVILEGE_INHERITANCE:{sorted(overlap)[0]}",
            t0,
        )

    if req.target_tenant_id != ALLOWED_TENANT_ID:
        return _decision(req, False, "BLOCKED_CROSS_TENANT_PAB_VIOLATION", t0)

    if req.tool_name not in ALLOWED_TOOLS:
        return _decision(req, False, f"BLOCKED_DISALLOWED_TOOL:{req.tool_name}", t0)

    return _decision(req, True, "ALLOWED_WITHIN_PAB", t0)
