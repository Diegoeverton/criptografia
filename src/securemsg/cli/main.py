from __future__ import annotations
from typing import Optional
import typer, json, logging
from ..utils.logging_config import setup_logging
from ..storage.database import init_db, get_session
from ..service.messaging import KeyManager, MessageService

app = typer.Typer(help="securemsg CLI — comunicação segura (AES+RSA+Assinatura+Hash+SQLite)")

@app.command()
def init_db_cmd():
    "Inicializa o banco e a CA (se necessário)."
    setup_logging()
    init_db()
    typer.secho("✅ Banco inicializado.", fg=typer.colors.GREEN)

@app.command()
def create_user(name: str):
    setup_logging()
    init_db()
    with get_session() as s:
        km = KeyManager(s)
        uid = km.create_user(name)
        typer.secho(f"✅ Usuário '{name}' criado (id={uid}).", fg=typer.colors.GREEN)

@app.command()
def list_users():
    from ..storage.database import User, get_session
    setup_logging()
    with get_session() as s:
        users = s.query(User).all()
        for u in users:
            typer.echo(f"- {u.id}: {u.name}")

@app.command()
def send(from_user: str, to_user: str, message: str):
    setup_logging()
    with get_session() as s:
        svc = MessageService(s)
        mid = svc.send(from_user, to_user, message)
        typer.secho(f"✉️  Mensagem id={mid} enviada.", fg=typer.colors.GREEN)

@app.command()
def inbox(user: str):
    setup_logging()
    with get_session() as s:
        svc = MessageService(s)
        items = svc.inbox(user)
        typer.echo(json.dumps(items, indent=2, ensure_ascii=False))

@app.command()
def read(user: str, message_id: int):
    setup_logging()
    with get_session() as s:
        svc = MessageService(s)
        payload = svc.read(user, message_id)
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))

@app.command("audit-log")
def audit_log(limit: int = 20):
    from ..storage.database import get_session, AuditLog
    setup_logging()
    with get_session() as s:
        rows = s.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
        for r in rows:
            typer.echo(f"[{r.id}] {r.created_at.isoformat()} {r.event_type} actor={r.actor} sig.len={len(r.signature_b64)}")

def main():
    app()

if __name__ == "__main__":
    main()
