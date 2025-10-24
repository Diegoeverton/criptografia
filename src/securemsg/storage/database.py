from __future__ import annotations
from typing import Optional
from datetime import datetime
from pathlib import Path

from sqlalchemy import Column, Integer, String, LargeBinary, DateTime, create_engine, Text, UniqueConstraint
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from . import models
from ..config import DB_PATH
import os, json

Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    public_key_pem = Column(Text, nullable=False)
    private_key_pem_enc = Column(LargeBinary, nullable=True)  # PK cifrada (opcional)
    created_at = Column(DateTime, default=datetime.utcnow)

class Certificate(Base):
    __tablename__ = "certificates"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, nullable=False)
    owner = Column(String(64), nullable=False)
    fingerprint = Column(String(128), nullable=False)      # hash da chave pública
    payload_json = Column(Text, nullable=False)            # cert em JSON (emitido pela CA)
    signature = Column(LargeBinary, nullable=False)        # assinatura da CA sobre o payload
    not_before = Column(DateTime, nullable=False)
    not_after = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    __table_args__ = (UniqueConstraint("user_id", name="uq_cert_user"),)

class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True)
    sender_id = Column(Integer, nullable=False)
    recipient_id = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    timestamp_iso = Column(String(40), nullable=False)
    replay_nonce_hex = Column(String(64), nullable=False)

    # Híbrido
    enc_symkey_b64 = Column(Text, nullable=False)   # AES key cifrada com RSA do destinatário
    iv_b64 = Column(Text, nullable=False)           # nonce/IV do AES-GCM
    ciphertext_b64 = Column(Text, nullable=False)   # payload cifrado (inclui tag)

    # Assinatura e hash
    msg_hash_hex = Column(String(128), nullable=False)
    signature_b64 = Column(Text, nullable=False)

    # Status
    status = Column(String(20), default="sent")     # sent/read

class ReplayNonce(Base):
    __tablename__ = "replay_nonces"
    id = Column(Integer, primary_key=True)
    sender_id = Column(Integer, nullable=False)
    nonce_hex = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class AuditLog(Base):
    __tablename__ = "audit_log"
    id = Column(Integer, primary_key=True)
    event_type = Column(String(64), nullable=False)
    actor = Column(String(64), nullable=True)
    details_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    signature_b64 = Column(Text, nullable=False)  # assinatura da CA sobre o evento

def get_engine():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    url = f"sqlite:///{DB_PATH}"
    return create_engine(url, future=True)

_engine = get_engine()
SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, future=True)

def init_db():
    Base.metadata.create_all(_engine)

def get_session() -> Session:
    return SessionLocal()
