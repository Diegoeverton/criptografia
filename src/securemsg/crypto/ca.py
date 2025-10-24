from __future__ import annotations
from typing import Dict, Any, Tuple
from datetime import datetime, timedelta
import json, base64, os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend

from .keys import (
    generate_rsa_private_key,
    serialize_private_key_pem,
    serialize_public_key_pem,
    load_private_key_pem,
    load_public_key_pem,
)
from .hashutils import sha256_hex
from ..config import CA_PRIV_PATH, CA_PUB_PATH

def ensure_ca_keys(key_size: int = 2048) -> Tuple[bytes, bytes]:
    if CA_PRIV_PATH.exists() and CA_PUB_PATH.exists():
        return CA_PRIV_PATH.read_bytes(), CA_PUB_PATH.read_bytes()
    CA_PRIV_PATH.parent.mkdir(parents=True, exist_ok=True)
    priv = generate_rsa_private_key(key_size)
    priv_pem = serialize_private_key_pem(priv, password=None)
    pub_pem = serialize_public_key_pem(priv.public_key())
    CA_PRIV_PATH.write_bytes(priv_pem)
    CA_PUB_PATH.write_bytes(pub_pem)
    return priv_pem, pub_pem

def _sign_with_ca(data: bytes, ca_priv_pem: bytes) -> bytes:
    priv = load_private_key_pem(ca_priv_pem)
    return priv.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

def _verify_with_ca(data: bytes, signature: bytes, ca_pub_pem: bytes) -> bool:
    pub = load_public_key_pem(ca_pub_pem)
    try:
        pub.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False

def issue_certificate(owner: str, public_key_pem: bytes, validity_days: int = 365) -> Dict[str, Any]:
    ca_priv, ca_pub = ensure_ca_keys()
    not_before = datetime.utcnow()
    not_after = not_before + timedelta(days=validity_days)

    payload = {
        "owner": owner,
        "public_key_pem": public_key_pem.decode("utf-8"),
        "fingerprint": sha256_hex(public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem),
        "not_before": not_before.isoformat() + "Z",
        "not_after": not_after.isoformat() + "Z",
        "issuer": "securemsg-mini-CA",
        "version": 1,
    }
    data = json.dumps(payload, sort_keys=True).encode("utf-8")
    signature = _sign_with_ca(data, ca_priv)
    payload["ca_signature_b64"] = base64.b64encode(signature).decode("ascii")
    return payload

def verify_certificate(payload: Dict[str, Any]) -> bool:
    ca_pub_pem = CA_PUB_PATH.read_bytes()
    sig_b64 = payload.get("ca_signature_b64", "")
    try:
        sig = base64.b64decode(sig_b64)
    except Exception:
        return False
    data = payload.copy()
    data.pop("ca_signature_b64", None)
    data_bytes = json.dumps(data, sort_keys=True).encode("utf-8")
    return _verify_with_ca(data_bytes, sig, ca_pub_pem)
