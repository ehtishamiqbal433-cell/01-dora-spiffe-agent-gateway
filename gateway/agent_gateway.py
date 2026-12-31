import hashlib
import json
import time
from typing import List
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="01 DORA Agent Gateway (NI-01)", version="1.0.0")

ALLOWED_TENANT_ID = "eu-bank-tenant-001"
ALLOWED_SPIFFE_PREFIX = "spiffe://eu-bank.dora/ns/ai-coding/sa/"
ALLOWED_TOOLS = {
    "bigquery.tables.get",
    "bigquery.jobs.query_sandbox",
    "git.pr.comment",
}
DENIED_ENTRA_ROLES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "User Administrator",
}


class ToolCallRequest(BaseModel):
    spiffe_id: str
    target_tenant_id: str
    tool_name: str
    entra_roles_in_token: List[str] = []
    payload_preview: str = ""


class GatewayDecision(BaseModel):
    allowed: bool
    reason: str
    latency_ms: float
    dora_audit_sha256: str


def seal_dora_receipt(req: ToolCallRequest, allowed: bool, reason: str) -> str:
    record = {
        "spiffe": req.spiffe_id,
        "tenant": req.target_tenant_id,
        "tool": req.tool_name,
        "allowed": allowed,
        "reason": reason,
        "ts": int(time.time()),
    }
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


@app.get("/healthz")
def healthz():
    return {"status": "ok", "module": "NI-01", "sla_ms": 120}


@app.post("/v1/gateway/authorize", response_model=GatewayDecision)
def authorize_tool_call(req: ToolCallRequest):
    t0 = time.perf_counter()

    if not req.spiffe_id.startswith(ALLOWED_SPIFFE_PREFIX):
        reason = "BLOCKED_INVALID_SPIFFE_SVID"
        return GatewayDecision(
            allowed=False,
            reason=reason,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            dora_audit_sha256=seal_dora_receipt(req, False, reason),
        )

    overlap = set(req.entra_roles_in_token).intersection(DENIED_ENTRA_ROLES)
    if overlap:
        reason = f"BLOCKED_HUMAN_PRIVILEGE_INHERITANCE:{sorted(overlap)[0]}"
        return GatewayDecision(
            allowed=False,
            reason=reason,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            dora_audit_sha256=seal_dora_receipt(req, False, reason),
        )

    if req.target_tenant_id != ALLOWED_TENANT_ID:
        reason = "BLOCKED_CROSS_TENANT_PAB_VIOLATION"
        return GatewayDecision(
            allowed=False,
            reason=reason,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            dora_audit_sha256=seal_dora_receipt(req, False, reason),
        )

    if req.tool_name not in ALLOWED_TOOLS:
        reason = f"BLOCKED_DISALLOWED_TOOL:{req.tool_name}"
        return GatewayDecision(
            allowed=False,
            reason=reason,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            dora_audit_sha256=seal_dora_receipt(req, False, reason),
        )

    reason = "ALLOWED_WITHIN_PAB"
    return GatewayDecision(
        allowed=True,
        reason=reason,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        dora_audit_sha256=seal_dora_receipt(req, True, reason),
    )
