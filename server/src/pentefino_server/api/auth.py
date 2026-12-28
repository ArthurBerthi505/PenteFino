"""Login com o GitHub."""

import secrets
from typing import Annotated

from fastapi import APIRouter, Cookie
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select

from pentefino_server.api.deps import (
    SESSION_COOKIE,
    SESSION_LIFETIME,
    STATE_COOKIE,
    AppServices,
    Database,
    create_session,
    end_session,
)
from pentefino_server.crypto import encrypt
from pentefino_server.github import GitHubError
from pentefino_server.models import User

router = APIRouter(prefix="/api/auth")


def _failed(base_url: str) -> RedirectResponse:
    response = RedirectResponse(f"{base_url}/?erro=login", 302)
    response.delete_cookie(STATE_COOKIE, path="/api/auth")
    return response


@router.get("/login")
def login(app: AppServices) -> RedirectResponse:
    state = secrets.token_urlsafe(32)
    response = RedirectResponse(app.github.authorize_url(state), 302)
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=600,
        path="/api/auth",
        httponly=True,
        secure=app.settings.secure_cookies,
        samesite="lax",
    )
    return response


@router.get("/callback")
def callback(
    app: AppServices,
    db: Database,
    code: str = "",
    state: str = "",
    expected: Annotated[str | None, Cookie(alias=STATE_COOKIE)] = None,
) -> RedirectResponse:
    base = app.settings.base_url
    # O `state` prova que o login começou neste navegador.
    if not code or not expected or not secrets.compare_digest(state.encode(), expected.encode()):
        return _failed(base)
    try:
        token = app.github.exchange_code(code)
        profile = app.github.user(token)
        github_id, name = int(profile["id"]), str(profile["login"])
    except (GitHubError, KeyError, TypeError, ValueError):
        return _failed(base)

    user = db.scalar(select(User).where(User.github_id == github_id))
    if user is None:
        user = User(github_id=github_id, login=name)
        db.add(user)
    # Só o necessário para mostrar quem está logado: sem e-mail.
    user.login = name[:100]
    user.name = str(profile.get("name") or "")[:200] or None
    user.avatar_url = str(profile.get("avatar_url") or "")[:500] or None
    user.token = encrypt(app.settings.encryption_key, token)
    db.flush()
    session = create_session(db, user.id)
    db.commit()

    response = RedirectResponse(f"{base}/painel", 302)
    response.delete_cookie(STATE_COOKIE, path="/api/auth")
    response.set_cookie(
        SESSION_COOKIE,
        session,
        max_age=int(SESSION_LIFETIME.total_seconds()),
        httponly=True,
        secure=app.settings.secure_cookies,
        samesite="lax",
    )
    return response


@router.post("/logout")
def logout(
    db: Database, token: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None
) -> JSONResponse:
    if token:
        end_session(db, token)
        db.commit()
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE)
    return response
