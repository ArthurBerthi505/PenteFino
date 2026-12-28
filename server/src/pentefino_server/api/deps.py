"""O que as rotas recebem: configuração, banco e o usuário da sessão."""

import hashlib
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Cookie, Depends, HTTPException, Request
from sqlalchemy import delete
from sqlalchemy.orm import Session

from pentefino_server.config import Settings
from pentefino_server.crypto import decrypt
from pentefino_server.db import SessionFactory
from pentefino_server.domains import Verifier
from pentefino_server.explain import Explainer
from pentefino_server.github import GitHub
from pentefino_server.limits import Gate
from pentefino_server.models import LoginSession, User, now
from pentefino_server.queue import JobQueue

SESSION_COOKIE = "pf_session"
STATE_COOKIE = "pf_oauth_state"
SESSION_LIFETIME = timedelta(days=7)


@dataclass(slots=True)
class Services:
    settings: Settings
    sessions: SessionFactory
    github: GitHub
    queue: JobQueue
    verifier: Verifier
    explainer: Explainer
    verifications: Gate


def services(request: Request) -> Services:
    found: Services = request.app.state.services
    return found


AppServices = Annotated[Services, Depends(services)]


def database(app: AppServices) -> Iterator[Session]:
    with app.sessions() as session:
        yield session


Database = Annotated[Session, Depends(database)]


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user_id: int) -> str:
    db.execute(delete(LoginSession).where(LoginSession.expires_at < now()))
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(id=_digest(token), user_id=user_id, expires_at=now() + SESSION_LIFETIME))
    return token


def end_session(db: Session, token: str) -> None:
    db.execute(delete(LoginSession).where(LoginSession.id == _digest(token)))


def current_user(
    db: Database, token: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None
) -> User:
    if token:
        session = db.get(LoginSession, _digest(token))
        if session is not None and session.expires_at > now():
            user = db.get(User, session.user_id)
            if user is not None:
                # Solta a conexão: a rota pode ainda esperar alguém de fora.
                db.commit()
                return user
    raise HTTPException(401, "entre com o GitHub para continuar")


CurrentUser = Annotated[User, Depends(current_user)]


def github_token(user: CurrentUser, app: AppServices) -> str:
    token = decrypt(app.settings.encryption_key, user.token) if user.token else None
    if token is None:
        raise HTTPException(401, "o acesso ao GitHub expirou; entre de novo")
    return token


GitHubToken = Annotated[str, Depends(github_token)]
