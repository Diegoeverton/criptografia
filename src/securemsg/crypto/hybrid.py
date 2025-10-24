from typing import Tuple
import os, json, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from .keys import load_public_key_pem, load_private_key_pem



def aes_gcm_encrypt(plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes, bytes]:
    key = os.urandom(32)  # 256-bit
    iv = os.urandom(12)   # 96-bit nonce
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, aad)
    return key, iv, ciphertext

def aes_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ciphertext, aad)

def rsa_oaep_wrap_key(sym_key: bytes, recipient_public_pem: bytes) -> bytes:
    pub = load_public_key_pem(recipient_public_pem)
    enc = pub.encrypt(
        sym_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return enc

def rsa_oaep_unwrap_key(enc_sym_key: bytes, recipient_private_pem: bytes, password: bytes = None) -> bytes:
    priv = load_private_key_pem(recipient_private_pem, password=password)
    key = priv.decrypt(
        enc_sym_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return key
