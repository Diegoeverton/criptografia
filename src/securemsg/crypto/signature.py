from typing import Optional
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from .keys import load_private_key_pem, load_public_key_pem

def sign_sha256_pss(message: bytes, private_key_pem: bytes, password: Optional[bytes] = None) -> bytes:
    priv = load_private_key_pem(private_key_pem, password=password)
    sig = priv.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return sig

def verify_sha256_pss(message: bytes, signature: bytes, public_key_pem: bytes) -> bool:
    pub = load_public_key_pem(public_key_pem)
    try:
        pub.verify(
            signature,
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
