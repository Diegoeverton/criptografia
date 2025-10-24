from __future__ import annotations
from pathlib import Path
from typing import Dict, Any
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from ..utils.logging_config import setup_logging
from ..storage.database import init_db, get_session
from ..service.messaging import KeyManager, MessageService

setup_logging()
init_db()
app = FastAPI(title="securemsg API")

# WebUI estática mínima (opcional): disponível em /webui
try:
    BASE_DIR = Path(__file__).resolve().parents[3]
    WEB_DIR = BASE_DIR / "webui"
    if WEB_DIR.exists():
        app.mount("/webui", StaticFiles(directory=str(WEB_DIR), html=True), name="webui")
except Exception:
    pass

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "https://seu-dominio.com"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class UserIn(BaseModel):
    name: str

class SendIn(BaseModel):
    sender: str
    recipient: str
    message: str

class ReadIn(BaseModel):
    user: str

@app.post("/users")
def create_user(payload: UserIn):
    with get_session() as s:
        km = KeyManager(s)
        uid = km.create_user(payload.name)
        return {"id": uid, "name": payload.name}

@app.post("/messages/send")
def send_message(payload: SendIn):
    with get_session() as s:
        svc = MessageService(s)
        try:
            mid = svc.send(payload.sender, payload.recipient, payload.message)
            return {"id": mid}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

@app.get("/messages/inbox/{user}")
def inbox(user: str):
    with get_session() as s:
        svc = MessageService(s)
        return svc.inbox(user)

@app.post("/messages/{mid}/read")
def read(mid: int, payload: ReadIn):
    with get_session() as s:
        svc = MessageService(s)
        try:
            data = svc.read(payload.user, mid)
            return data
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))
