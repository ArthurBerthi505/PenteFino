"""Repositórios que a pessoa escolheu analisar."""

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from pentefino_server.api.common import history, lock_user, owned, scan_summary, start_scan
from pentefino_server.api.deps import AppServices, CurrentUser, Database, GitHubToken
from pentefino_server.github import can_scan
from pentefino_server.models import Repository

router = APIRouter(prefix="/api")

MAX_REPOSITORIES = 50


class NewRepository(BaseModel):
    full_name: str = Field(min_length=3, max_length=200)


def _repository(db: Database, user: CurrentUser, item: Repository) -> dict[str, Any]:
    scans = history(db, user, repository_id=item.id)
    return {"id": item.id, "full_name": item.full_name, "scans": scans}


@router.get("/github/repositories")
def available(
    app: AppServices, db: Database, user: CurrentUser, token: GitHubToken
) -> list[dict[str, Any]]:
    found = app.github.repositories(token)
    added = set(db.scalars(select(Repository.github_id).where(Repository.user_id == user.id)))
    return [{"full_name": item["full_name"], "added": item["id"] in added} for item in found]


@router.get("/repositories")
def index(db: Database, user: CurrentUser) -> list[dict[str, Any]]:
    items = db.scalars(
        select(Repository).where(Repository.user_id == user.id).order_by(Repository.full_name)
    )
    return [_repository(db, user, item) for item in items]


@router.post("/repositories", status_code=201)
def add(
    body: NewRepository, app: AppServices, db: Database, user: CurrentUser, token: GitHubToken
) -> dict[str, Any]:
    found = app.github.repository(token, body.full_name)
    if not can_scan(found):
        raise HTTPException(403, "só dá para analisar repositórios públicos em que você escreve")
    lock_user(db, user)
    mine = db.scalars(select(Repository).where(Repository.user_id == user.id)).all()
    if any(item.github_id == found["id"] for item in mine):
        raise HTTPException(409, "esse repositório já está na lista")
    if len(mine) >= MAX_REPOSITORIES:
        raise HTTPException(429, f"o limite é de {MAX_REPOSITORIES} repositórios")
    item = Repository(user_id=user.id, github_id=found["id"], full_name=found["full_name"])
    db.add(item)
    db.commit()
    return _repository(db, user, item)


@router.get("/repositories/{identifier}")
def show(identifier: int, db: Database, user: CurrentUser) -> dict[str, Any]:
    return _repository(db, user, owned(db, Repository, identifier, user))


@router.delete("/repositories/{identifier}", status_code=204)
def remove(identifier: int, db: Database, user: CurrentUser) -> None:
    db.delete(owned(db, Repository, identifier, user))
    db.commit()


@router.post("/repositories/{identifier}/scans", status_code=202)
def scan(
    identifier: int, app: AppServices, db: Database, user: CurrentUser, token: GitHubToken
) -> dict[str, Any]:
    item = owned(db, Repository, identifier, user)
    db.commit()
    # Confere de novo a cada análise: permissão e visibilidade mudam.
    found = app.github.repository(token, item.full_name)
    if found.get("id") != item.github_id:
        raise HTTPException(409, "o repositório mudou de nome; remova e adicione de novo")
    if not can_scan(found):
        raise HTTPException(403, "você não tem mais acesso de escrita, ou ele ficou privado")
    if found.get("size", 0) > app.settings.max_repo_mb * 1024:
        raise HTTPException(413, f"repositório maior que {app.settings.max_repo_mb} MB")
    return scan_summary(start_scan(db, app, user, repository=item))
