import hashlib
from typing import Dict
from gateway.agent_gateway import GatewayDecision


def build_mldsa_ledger_payload(
    decision: GatewayDecision,
    prev_entry_sha3_256: str,
    signature_b64: str,
    public_key_material: bytes,
    ledger_id: str = "dora-ni01-ni04-chain",
    actor_id: str = "ni01-gateway-signer",
    signature_algorithm: str = "ML-DSA-65",
) -> Dict[str, object]:
    pk_fingerprint = hashlib.sha3_256(public_key_material).hexdigest()
    return {
        "ledger_id": ledger_id,
        "prev_entry_sha3_256": prev_entry_sha3_256,
        "actor_id": actor_id,
        "event_type": "DORA_GATEWAY_DECISION",
        "payload": {
            "receipt_version": decision.receipt_version,
            "dora_audit_sha256": decision.dora_audit_sha256,
            "allowed": str(decision.allowed).lower(),
            "reason": decision.reason,
        },
        "signature_algorithm": signature_algorithm,
        "signature_b64": signature_b64,
        "public_key_fingerprint_sha3_256": pk_fingerprint,
    }
