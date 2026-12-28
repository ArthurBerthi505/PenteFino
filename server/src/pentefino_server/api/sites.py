"""Sites: só são conferidos depois que a pessoa prova que controla o domínio."""

import secrets
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from pentefino_server.api.common import history, lock_user, owned, scan_summary, start_scan
from pentefino_server.api.deps import AppServices, CurrentUser, Database
from pentefino_server.domains import FILE_PATH, DomainError, normalize_host, proof, txt_name
from pentefino_server.models import Site, now

router = APIRouter(prefix="/api/sites")

MAX_SITES = 20


class NewSite(BaseModel):
    address: str = Field(min_length=3, max_length=300)


def _site(db: Database, user: CurrentUser, site: Site) -> dict[str, Any]:
    return {
        "id": site.id,
        "host": site.host,
        "verified": site.verified_at is not None,
        "proof": {
            "txt_name": txt_name(site.host),
            "txt_value": proof(site.token),
            "file_url": f"https://{site.host}{FILE_PATH}",
        },
        "scans": history(db, user, site_id=site.id),
    }


@router.get("")
def index(db: Database, user: CurrentUser) -> list[dict[str, Any]]:
    sites = db.scalars(select(Site).where(Site.user_id == user.id).order_by(Site.host))
    return [_site(db, user, site) for site in sites]


@router.post("", status_code=201)
def add(body: NewSite, db: Database, user: CurrentUser) -> dict[str, Any]:
    try:
        host = normalize_host(body.address)
    except DomainError as error:
        raise HTTPException(422, str(error)) from None
    lock_user(db, user)
    mine = db.scalars(select(Site).where(Site.user_id == user.id)).all()
    if any(site.host == host for site in mine):
        raise HTTPException(409, "esse site já está na lista")
    if len(mine) >= MAX_SITES:
        raise HTTPException(429, f"o limite é de {MAX_SITES} sites")
    site = Site(user_id=user.id, host=host, token=secrets.token_hex(16))
    db.add(site)
    db.commit()
    return _site(db, user, site)


@router.get("/{identifier}")
def show(identifier: int, db: Database, user: CurrentUser) -> dict[str, Any]:
    return _site(db, user, owned(db, Site, identifier, user))


@router.delete("/{identifier}", status_code=204)
def remove(identifier: int, db: Database, user: CurrentUser) -> None:
    db.delete(owned(db, Site, identifier, user))
    db.commit()


@router.post("/{identifier}/verify")
def verify(identifier: int, app: AppServices, db: Database, user: CurrentUser) -> dict[str, Any]:
    site = owned(db, Site, identifier, user)
    # O site conferido pode demorar de propósito: sem conexão presa, e um pedido por pessoa.
    db.commit()
    with app.verifications.enter(user.id) as free:
        if not free:
            raise HTTPException(429, "há uma verificação em andamento; tente em instantes")
        found = app.verifier.verify(site.host, site.token)
    if not found:
        raise HTTPException(
            422,
            f"a prova não foi encontrada em {site.host}. Só dá para verificar um site que você "
            "administra. Se for seu, um registro DNS pode levar alguns minutos para aparecer",
        )
    site.verified_at = now()
    db.commit()
    return _site(db, user, site)


@router.post("/{identifier}/scans", status_code=202)
def scan(identifier: int, app: AppServices, db: Database, user: CurrentUser) -> dict[str, Any]:
    site = owned(db, Site, identifier, user)
    if site.verified_at is None:
        raise HTTPException(403, "prove antes que o domínio é seu")
    return scan_summary(start_scan(db, app, user, site=site))
