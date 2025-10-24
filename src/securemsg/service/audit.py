from __future__ import annotations
from typing import Dict, Any
import json, base64
from datetime import datetime

from ..storage.database import get_session, AuditLog
from ..crypto.ca import ensure_ca_keys
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from ..crypto.keys import load_private_key_pem, load_public_key_pem

class AuditLogger:
    def __init__(self) -> None:
        self._ca_priv, self._ca_pub = ensure_ca_keys()

    def _sign(self, data: bytes) -> bytes:
        priv = load_private_key_pem(self._ca_priv)
        return priv.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

    def log(self, event_type: str, actor: str, details: Dict[str, Any]) -> int:
        payload = {
            "event_type": event_type,
            "actor": actor,
            "details": details,
            "ts": datetime.utcnow().isoformat() + "Z",
        }
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        sig = self._sign(data)
        sig_b64 = base64.b64encode(sig).decode("ascii")
        with get_session() as s:
            rec = AuditLog(
                event_type=event_type,
                actor=actor,
                details_json=json.dumps(details),
                signature_b64=sig_b64,
            )
            s.add(rec); s.commit()
            return rec.id
