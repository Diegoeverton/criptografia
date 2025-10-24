from __future__ import annotations
from typing import Optional, Tuple
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

def generate_rsa_private_key(key_size: int = 2048):
    # Geração de chave privada RSA
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size, backend=default_backend())

def generate_ecc_private_key(curve = ec.SECP256R1()):
    # Geração de chave privada ECC
    return ec.generate_private_key(curve, backend=default_backend())

def serialize_private_key_pem(priv_key, password: Optional[bytes] = None) -> bytes:
    enc = serialization.NoEncryption()
    if password:
        enc = serialization.BestAvailableEncryption(password)
    return priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc
    )

def serialize_public_key_pem(pub_key) -> bytes:
    return pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def load_private_key_pem(pem: bytes, password: Optional[bytes] = None):
    return serialization.load_pem_private_key(pem, password=password, backend=default_backend())

def load_public_key_pem(pem: bytes):
    return serialization.load_pem_public_key(pem, backend=default_backend())

def fingerprint_public_key_hex(pub_pem: bytes) -> str:
    # SHA-256 fingerprint of the DER SubjectPublicKeyInfo
    pub = load_public_key_pem(pub_pem)
    der = pub.public_bytes(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256(), backend=default_backend()); h.update(der); return h.finalize().hex()
