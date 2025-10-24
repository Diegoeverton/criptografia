from __future__ import annotations
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime, timedelta
import os, json, base64, logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..utils.logging_config import setup_logging
from ..config import RSA_KEY_SIZE, PRIVATE_KEY_PASSPHRASE, REPLAY_WINDOW_SECONDS
from ..storage.database import get_session, init_db, User, Message, ReplayNonce, Certificate
from ..crypto import keys as kutil
from ..crypto.hashutils import sha256_hex, blake2b_hex
from ..crypto.signature import sign_sha256_pss, verify_sha256_pss
from ..crypto.hybrid import aes_gcm_encrypt, aes_gcm_decrypt, rsa_oaep_wrap_key, rsa_oaep_unwrap_key
from ..crypto.ca import issue_certificate, verify_certificate
from .audit import AuditLogger

log = logging.getLogger("securemsg.messaging")

class KeyManager:
    def __init__(self, session: Session) -> None:
        self.s = session


    def create_user(self, name: str) -> int:
        # Gera par RSA e certificado
        priv = kutil.generate_rsa_private_key(RSA_KEY_SIZE) # <- Criando a chave privada para o usuário
        priv_pem = kutil.serialize_private_key_pem(priv, password=(PRIVATE_KEY_PASSPHRASE.encode() if PRIVATE_KEY_PASSPHRASE else None))
        pub_pem = kutil.serialize_public_key_pem(priv.public_key())
        cert_payload = issue_certificate(name, pub_pem)
        assert verify_certificate(cert_payload), "Falha ao verificar certificado emitido"
        fingerprint = cert_payload["fingerprint"]

        u = User(name=name, public_key_pem=pub_pem.decode("utf-8"), private_key_pem_enc=priv_pem)
        self.s.add(u); self.s.flush()
        cert = Certificate(
            user_id=u.id,
            owner=name,
            fingerprint=fingerprint,
            payload_json=json.dumps(cert_payload),
            signature=base64.b64decode(cert_payload["ca_signature_b64"]),
            not_before=datetime.fromisoformat(cert_payload["not_before"].rstrip("Z")),
            not_after=datetime.fromisoformat(cert_payload["not_after"].rstrip("Z")),
        )
        self.s.add(cert); self.s.commit()
        return u.id

    def get_user(self, name: str) -> Optional[User]:
        return self.s.execute(select(User).where(User.name == name)).scalar_one_or_none()

# comente a função abaixo para nao ter o audit logger

class MessageService:
    def __init__(self, session: Session) -> None:
        self.s = session
        self.audit = AuditLogger()

    def _check_replay(self, sender_id: int, nonce_hex: str, ts_iso: str) -> None:
        # Verifica nonce duplicado
        exists = self.s.execute(select(ReplayNonce).where(ReplayNonce.sender_id == sender_id, ReplayNonce.nonce_hex == nonce_hex)).scalar_one_or_none()
        if exists:
            raise ValueError("Nonce já utilizado (possível replay)")

        # Verifica janela de tempo (opcional)
        if REPLAY_WINDOW_SECONDS > 0:
            ts = datetime.fromisoformat(ts_iso.rstrip("Z"))
            delta = datetime.utcnow() - ts
            if abs(delta.total_seconds()) > REPLAY_WINDOW_SECONDS:
                raise ValueError("Timestamp fora da janela permitida")

        rn = ReplayNonce(sender_id=sender_id, nonce_hex=nonce_hex)
        self.s.add(rn)

    def send(self, sender: str, recipient: str, message_text: str) -> int:
        sender_u = self.s.execute(select(User).where(User.name == sender)).scalar_one_or_none()
        recipient_u = self.s.execute(select(User).where(User.name == recipient)).scalar_one_or_none()
        if not sender_u or not recipient_u:
            raise ValueError("Remetente ou destinatário inexistente")

        # Hash & assinatura ANTES da cifragem
        msg_bytes = message_text.encode("utf-8")
        msg_hash = sha256_hex(msg_bytes)
        signature = sign_sha256_pss(msg_bytes, sender_u.private_key_pem_enc, password=(os.getenv("PRIVATE_KEY_PASSPHRASE") or None).encode() if os.getenv("PRIVATE_KEY_PASSPHRASE") else None)

        # Nonce (contra replay) + timestamp no payload cifrado
        replay_nonce = os.urandom(16).hex()
        timestamp_iso = datetime.utcnow().isoformat() + "Z"
        payload = {"m": message_text, "from": sender, "to": recipient, "ts": timestamp_iso, "nonce": replay_nonce}
        payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        # AES-GCM (AAD inclui 'sender|recipient|ts|nonce' para vincular metadados à tag)
        aad = f"{sender}|{recipient}|{timestamp_iso}|{replay_nonce}".encode("utf-8")
        sym_key, iv, ciphertext = aes_gcm_encrypt(payload_bytes, aad=aad)

        # Envelopamento RSA da chave simétrica
        enc_symkey = rsa_oaep_wrap_key(sym_key, recipient_u.public_key_pem.encode("utf-8"))

        # Persistência
        self._check_replay(sender_u.id, replay_nonce, timestamp_iso)
        rec = Message(
            sender_id=sender_u.id,
            recipient_id=recipient_u.id,
            timestamp_iso=timestamp_iso,
            replay_nonce_hex=replay_nonce,
            enc_symkey_b64=base64.b64encode(enc_symkey).decode("ascii"),
            iv_b64=base64.b64encode(iv).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
            msg_hash_hex=msg_hash,
            signature_b64=base64.b64encode(signature).decode("ascii"),
            status="sent",
        )
        self.s.add(rec); self.s.commit()
        self.audit.log("message.sent", actor=sender, details={"id": rec.id, "to": recipient, "ts": timestamp_iso})
        return rec.id

    def inbox(self, user: str) -> list:
        user_u = self.s.execute(select(User).where(User.name == user)).scalar_one_or_none()
        if not user_u:
            raise ValueError("Usuário não existe")
        rows = self.s.execute(select(Message).where(Message.recipient_id == user_u.id).order_by(Message.id.desc())).scalars().all()
        return [
            {
                "id": r.id,
                "from": self._name_by_id(r.sender_id),
                "to": user,
                "created_at": r.created_at.isoformat() + "Z",
                "status": r.status,
                "ts": r.timestamp_iso,
            }
            for r in rows
        ]

    def read(self, user: str, message_id: int) -> Dict[str, Any]:
        user_u = self.s.execute(select(User).where(User.name == user)).scalar_one_or_none()
        if not user_u:
            raise ValueError("Usuário não existe")
        msg = self.s.execute(select(Message).where(Message.id == message_id, Message.recipient_id == user_u.id)).scalar_one_or_none()
        if not msg:
            raise ValueError("Mensagem não encontrada")

        # Desenvelopa chave AES
        enc_symkey = base64.b64decode(msg.enc_symkey_b64)
        sym_key = rsa_oaep_unwrap_key(enc_symkey, user_u.private_key_pem_enc, password=(os.getenv("PRIVATE_KEY_PASSPHRASE") or None).encode() if os.getenv("PRIVATE_KEY_PASSPHRASE") else None)

        # Decifra
        iv = base64.b64decode(msg.iv_b64)
        ciphertext = base64.b64decode(msg.ciphertext_b64)
        aad = f"{self._name_by_id(msg.sender_id)}|{self._name_by_id(msg.recipient_id)}|{msg.timestamp_iso}|{msg.replay_nonce_hex}".encode("utf-8")
        payload_bytes = aes_gcm_decrypt(sym_key, iv, ciphertext, aad=aad)
        payload = json.loads(payload_bytes.decode("utf-8"))

        # Verifica assinatura
        sender = self.s.get(User, msg.sender_id)
        valid_sig = verify_sha256_pss(payload["m"].encode("utf-8"), base64.b64decode(msg.signature_b64), sender.public_key_pem.encode("utf-8"))
        if not valid_sig:
            raise ValueError("Assinatura inválida")

        # Verifica hash
        if sha256_hex(payload["m"].encode("utf-8")) != msg.msg_hash_hex:
            raise ValueError("Hash divergente (integridade corrompida)")

        # Marca como lida
        if msg.status != "read":
            msg.status = "read"
            self.s.commit()
        self.audit.log("message.read", actor=user, details={"id": msg.id, "from": self._name_by_id(msg.sender_id)})
        return payload

    def _name_by_id(self, uid: int) -> str:
        u = self.s.get(User, uid)
        return u.name if u else f"user#{uid}"
