from typing import Union
import hashlib

BytesLike = Union[bytes, bytearray]

def sha256_hex(data: BytesLike) -> str:
    return hashlib.sha256(data).hexdigest()

def blake2b_hex(data: BytesLike) -> str:
    return hashlib.blake2b(data).hexdigest()
