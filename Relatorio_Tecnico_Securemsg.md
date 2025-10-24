# Relatório Técnico — Sistema Modular de Comunicação Segura (securemsg)
**Data:** 2025-10-24 14:17  
**Autor:** Arnaldo Damião / Arthur Ferreira (execução e validação)  
**Projeto:** `securemsg` — AES-GCM + RSA-OAEP + RSA-PSS + SHA-256/BLAKE2b + SQLite + Mini-CA + Anti‑Replay + Auditoria

---

## 1) Conceitos (Explicação no estilo Feynman — simples, direto e com analogias)

### 1.1 AES (Criptografia Simétrica)
- **Ideia simples**: um **mesmo segredo** (chave) serve para **trancar e destrancar** a mensagem.  
- **Por que usamos**: é **muito rápido** para dados grandes e já traz **integridade** quando usamos **GCM (Galois/Counter Mode)**, que gera uma **tag** indicando se houve alteração.  
- **Neste projeto**: usamos **AES‑256‑GCM** (chave de 256 bits, `iv` de 12 bytes, `aad` para vincular metadados).  
- **Arquivos .py**:  
  - `src/securemsg/crypto/hybrid.py`: `aes_gcm_encrypt`, `aes_gcm_decrypt`

### 1.2 RSA / ECC (Criptografia Assimétrica)
- **Ideia simples**: cada pessoa tem **duas chaves**: uma **pública** (compartilha) e uma **privada** (segredo). O que é cifrado com uma, só a outra abre.  
- **Por que usamos**: para enviar **chaves simétricas** com segurança a cada destinatário, sem combinar senha antes.  
- **Neste projeto**: usamos **RSA‑OAEP(SHA‑256)** para **envelopar** a chave AES. O suporte **ECC** está previsto (ex.: `SECP256R1`) para futuras extensões.  
- **Arquivos .py**:  
  - `src/securemsg/crypto/keys.py`: gerar/serializar chaves RSA, ECC (opcional)  
  - `src/securemsg/crypto/hybrid.py`: `rsa_oaep_wrap_key`, `rsa_oaep_unwrap_key`

### 1.3 Assinaturas Digitais (RSA‑PSS + SHA‑256)
- **Ideia simples**: provar que **“eu escrevi isso”** e que **“não foi alterado”**. Eu assino com minha **chave privada**; qualquer um confere com a **pública**.  
- **Neste projeto**: o **hash SHA‑256** do texto **original** é assinado com **RSA‑PSS**. Na leitura, validamos a assinatura com a chave pública do remetente.  
- **Arquivos .py**:  
  - `src/securemsg/crypto/signature.py`: `sign_sha256_pss`, `verify_sha256_pss`

### 1.4 Hashes Criptográficos (SHA‑256, BLAKE2b)
- **Ideia simples**: uma **impressão digital** do conteúdo. Pequena mudança ⇒ hash totalmente diferente.  
- **Por que usamos**: verificar **integridade** rapidamente e como **entrada** para assinatura digital.  
- **Neste projeto**: calculamos **SHA‑256** do plaintext e salvamos no banco para conferir junto com a assinatura. Também há utilitário **BLAKE2b** para experimentos.  
- **Arquivos .py**:  
  - `src/securemsg/crypto/hashutils.py`: `sha256_hex`, `blake2b_hex`

---

## 2) Arquitetura e Decisões de Projeto (o “porquê” de cada peça)

### 2.1 Visão Geral
- **Híbrido**: texto é cifrado com **AES‑GCM** (rápido); a **chave AES** é cifrada com **RSA‑OAEP** (seguro para troca).  
- **Autenticidade/Não‑repúdio**: **assinatura RSA‑PSS** do hash do plaintext.  
- **Integridade dupla**: **tag GCM** + **verificação SHA‑256 assinado**.  
- **Anti‑Replay**: **timestamp ISO‑8601** + **nonce aleatório (16B)** persistido em `ReplayNonce`.  
- **Confiança (mini‑CA)**: uma **autoridade simulada** assina um “certificado” JSON com a chave pública do usuário.  
- **Armazenamento**: **SQLite** com SQLAlchemy.  
- **Interfaces**: **CLI** (Typer) e **API** (FastAPI) + **WebUI** estática.

### 2.2 Mapeamento por Módulo
- **Criptografia**
  - `crypto/hybrid.py`: AES‑GCM (`aes_gcm_encrypt/decrypt`), RSA‑OAEP (`wrap/unwrap`)
  - `crypto/signature.py`: Assinatura RSA‑PSS (assinar/verificar)
  - `crypto/hashutils.py`: SHA‑256/BLAKE2b
  - `crypto/keys.py`: geração/serialização de chaves (RSA/ECC)
  - `crypto/ca.py`: **mini‑CA** (emissão/verificação de “certificado” JSON)
- **Regras de Negócio**
  - `service/messaging.py`: `MessageService` (**send/read**), **anti‑replay**, AAD no GCM, integra assinatura e hash
  - `service/audit.py`: `AuditLogger` com assinatura da CA
- **Persistência**
  - `storage/database.py`: modelos `User`, `Message`, `ReplayNonce`, `AuditLog`, `Certificate` + `init_db()`
- **Config/Logs**
  - `config.py`: `RSA_KEY_SIZE`, `REPLAY_WINDOW_SECONDS`, `PRIVATE_KEY_PASSPHRASE`, caminhos da CA/DB
  - `utils/logging_config.py`: formato/nível de log
- **Interface**
  - `cli/main.py`: comandos Typer (`init-db`, `create-user`, `send`, `inbox`, `read`, `audit-log`)
  - `api/main.py`: endpoints FastAPI (`/users`, `/messages/...`) + CORS + mount `/webui`
  - `webui/index.html`: UI estática com `fetch()`

### 2.3 Decisões Técnicas (e justificativas)
- **AES‑GCM**: une **confidencialidade** e **integridade** num só passo e é **performático**.
- **RSA‑OAEP(SHA‑256)**: padrão moderno para **envelopar** a chave simétrica com segurança contra ataques de padding.
- **RSA‑PSS + SHA‑256**: modo de assinatura recomendado (salt aleatório) e hash robusto.
- **Hash do plaintext** (antes de cifrar): garante **não‑repúdio** do conteúdo original (quem assina não pode negar), e validamos depois de decifrar.
- **AAD em GCM**: amarra **metadados** (`sender|recipient|ts|nonce`) à tag de integridade (se alguém mexer nos metadados, a decriptação falha).
- **Anti‑Replay**: `nonce` único por remetente + `timestamp`. Opcionalmente rejeitamos mensagens fora de janela (`REPLAY_WINDOW_SECONDS`).
- **Mini‑CA**: controla quais chaves públicas são “confiáveis” dentro do sistema; é simples, mas didático. Futuro: X.509 real.
- **SQLite**: atende o escopo (simples/portável) e facilita avaliação. Em produção: Postgres/KMS/etc.

---

## 3) Demonstrações (saídas reais/esperadas de terminal e logs)

### 3.1 CLI — Fluxo Completo
```bash
# 1) Inicializar banco + CA
python -m securemsg.cli init-db
# -> ✅ Banco inicializado.

# 2) Criar usuários
python -m securemsg.cli create-user --name Alice
# -> ✅ Usuário 'Alice' criado (id=1).
python -m securemsg.cli create-user --name Bob
# -> ✅ Usuário 'Bob' criado (id=2).

# 3) Enviar mensagem
python -m securemsg.cli send --from-user Alice --to-user Bob --message "Segredo: 42."
# -> ✉️  Mensagem id=1 enviada.

# 4) Inbox do Bob
python -m securemsg.cli inbox --user Bob
# -> [
#      { "id": 1, "from": "Alice", "to": "Bob", "created_at": "...Z", "status": "sent", "ts": "..." }
#    ]

# 5) Leitura (Bob)
python -m securemsg.cli read --user Bob --message-id 1
# -> { "m": "Segredo: 42.", "from": "Alice", "to": "Bob", "ts": "...Z", "nonce": "..." }
```

### 3.2 Logs (Nível DEBUG sugerido)
```bash
# Linux/macOS
LOG_LEVEL=DEBUG uvicorn securemsg.api.main:app --port 8000
# Windows (PowerShell)
$env:LOG_LEVEL="DEBUG"; uvicorn securemsg.api.main:app --port 8000
```
**Exemplo (resumo)**:
```
INFO  [securemsg.messaging] message.sent actor=Alice id=1 to=Bob ts=2025-10-24T13:00:00Z
INFO  [securemsg.messaging] message.read actor=Bob id=1 from=Alice
```
> Os detalhes de auditoria são armazenados em `audit_log` com **assinatura da CA** (campo `signature_b64`).

### 3.3 API + WebUI
- **Swagger**: `http://localhost:8000/docs`
- **WebUI**: `http://localhost:8000/webui`
- **Exemplo cURL**:
```bash
curl -X POST http://localhost:8000/users -H "Content-Type: application/json" -d '{"name":"Carol"}'
curl -X POST http://localhost:8000/messages/send -H "Content-Type: application/json"   -d '{"sender":"Alice","recipient":"Bob","message":"Oi Bob"}'
curl http://localhost:8000/messages/inbox/Bob
curl -X POST http://localhost:8000/messages/1/read -H "Content-Type: application/json" -d '{"user":"Bob"}'
```

---

## 4) Segurança, Ameaças e Melhorias Futuras

### 4.1 Ameaças Consideradas
- **Interceptação**: mitigada por **AES‑GCM** (confidencialidade, integridade).
- **Alteração de metadados**: mitigada via **AAD** (qualquer mudança invalida a tag GCM).
- **Replay**: mitigado por **nonce + timestamp** (e janela opcional).
- **Impersonação** (troca de chaves públicas): mitigada por **mini‑CA** (assinatura/validação de certificados internos).
- **Não‑repúdio**: garantido por **assinatura RSA‑PSS** do hash do plaintext.

### 4.2 Pontos de Atenção
- **Proteção das chaves privadas dos usuários**: hoje ficam no banco, **opcionalmente cifradas** com `PRIVATE_KEY_PASSPHRASE`. Em produção, use **HSM/TPM/KMS** e políticas de rotação.  
- **Mini‑CA** é **didática** (não X.509). Em ambientes reais, use **PKI padrão**, CRL/OCSP, carimbo do tempo (TSA).  
- **Gestão de sessão/identidade**: o sistema não implementa **autenticação multifator**; para produção, adicione MFA/IdP.  
- **Hardening operacional**: rate limit, HTTPS obrigatório, logging com segregação, backup/criptografia em repouso do SQLite, secrets em cofre.  
- **ECC/Ed25519**: podem substituir/conviver com RSA para chaves menores e alta segurança/velocidade.

### 4.3 Melhorias Futuras (roadmap pragmático)
1. **Autenticação** (MFA/OIDC) para a API e a WebUI.  
2. **PKI real** (X.509) com CA offline, CRL/OCSP, perfis de certificado.  
3. **Chaves em hardware** (YubiKey, TPM) e **carimbo do tempo** (TSA) para fortalecer **não‑repúdio**.  
4. **Assinaturas e verificações em lote** (já suportado conceitualmente; adicionar endpoints/CLI dedicados).  
5. **Rotação/Revogação** de chaves e certificados (janela de validade, CRL).  
6. **Política anti‑replay mais estrita**: habilitar `REPLAY_WINDOW_SECONDS`.  
7. **Auditoria imutável**: ancorar hash do log em um **ledger** (ex.: hash diário publicado).

---

## 5) Como cada requisito do enunciado foi atendido (checklist)
- **Geração de chaves (RSA/ECC)**: `crypto/keys.py` (CLI: `create-user`)  
- **Criptografia híbrida (AES + RSA)**: `crypto/hybrid.py` (usado em `service/messaging.py`)  
- **Assinatura digital**: `crypto/signature.py` (integrada em `send/read`)  
- **Verificação de integridade (SHA‑256/BLAKE2b)**: `crypto/hashutils.py` + conferência em `read()`  
- **Armazenamento temporário**: SQLite em `storage/database.py`  
- **Interface mínima**: **CLI** (`cli/main.py`) e **Web/API** (`api/main.py`, `webui/index.html`)  
- **Opcionais implementados**: múltiplos usuários, timestamp+nonce (anti‑replay), mini‑CA, auditoria assinada

---

## 6) Referência rápida (arquivos e funções críticas)
- `crypto/hybrid.py`: `aes_gcm_encrypt/decrypt`, `rsa_oaep_wrap_key/unwrap_key`  
- `crypto/signature.py`: `sign_sha256_pss`, `verify_sha256_pss`  
- `crypto/hashutils.py`: `sha256_hex`, `blake2b_hex`  
- `crypto/keys.py`: `generate_rsa_private_key`, `generate_ecc_private_key`, `serialize_*`, `load_*`  
- `crypto/ca.py`: `ensure_ca_keys`, `issue_certificate`, `verify_certificate`  
- `service/messaging.py`: `MessageService.send/read`, `KeyManager.create_user`  
- `service/audit.py`: `AuditLogger.log`  
- `storage/database.py`: modelos, `init_db()`  
- `cli/main.py`: comandos CLI  
- `api/main.py`: endpoints + CORS + WebUI  
- `webui/index.html`: UI estática com `fetch()`

---

## 7) Conclusão (Feynman-style)
Imagine duas caixas: uma **tranca veloz** (AES‑GCM) e uma **tranca publicamente verificável** (RSA). Colocamos o **bilhete** (mensagem) na caixa rápida (AES). A **chave dessa caixa** é guardada dentro da **caixa assimétrica** (RSA) do destinatário. Antes de fechar tudo, o remetente **assina** o bilhete (prova de autoria) e guarda uma **impressão digital** (hash). Na chegada, o destinatário abre a caixa RSA para recuperar a chave do AES, abre o conteúdo e confere a assinatura e o hash. Se alguém tentar repetir o envio antigo, o **nonce** e o **timestamp** nos avisam. Toda ação deixa um **rastro assinado** (auditoria).
Em linguagem de rua: **rápido para cifrar, difícil para fraudar, fácil de provar.**
