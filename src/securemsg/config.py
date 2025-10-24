from typing import Optional
import os
from pathlib import Path

DATA_DIR = Path(os.getenv("SECUREMSG_DATA_DIR", "./data")).resolve()
DB_PATH = DATA_DIR / "securemsg.db"
CA_PRIV_PATH = DATA_DIR / "ca_private.pem"
CA_PUB_PATH = DATA_DIR / "ca_public.pem"

# Janela de replay (segundos) – mensagens com timestamp muito antigas podem ser rejeitadas (0 = desabilita)
REPLAY_WINDOW_SECONDS = int(os.getenv("REPLAY_WINDOW_SECONDS", "0"))

# Tamanho das chaves
RSA_KEY_SIZE = int(os.getenv("RSA_KEY_SIZE", "2048"))

# Passphrase (opcional) para criptografar chaves privadas dos usuários no banco
PRIVATE_KEY_PASSPHRASE: Optional[str] = os.getenv("PRIVATE_KEY_PASSPHRASE") or None
