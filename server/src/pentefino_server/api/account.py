"""Dados da conta: ver, baixar e excluir (LGPD)."""

from typing import Any

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import delete, select

from pentefino_server.api.common import finding_data, findings_of, scan_summary
from pentefino_server.api.deps import SESSION_COOKIE, AppServices, CurrentUser, Database
from pentefino_server.crypto import decrypt
from pentefino_server.models import Repository, Scan, ScanUsage, Site, User

router = APIRouter(prefix="/api/me")


@router.get("")
def me(app: AppServices, user: CurrentUser) -> dict[str, Any]:
    return {
        "login": user.login,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "explanations": app.settings.explanations,
    }


@router.get("/export")
def export(db: Database, user: CurrentUser) -> JSONResponse:
    """Tudo que a plataforma guarda sobre a pessoa, menos o token."""
    repositories = db.scalars(select(Repository).where(Repository.user_id == user.id))
    sites = db.scalars(select(Site).where(Site.user_id == user.id))
    scans = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.id))
    usage = db.scalars(select(ScanUsage.created_at).where(ScanUsage.user_id == user.id))
    data = {
        "analysis_requests": [moment.isoformat() for moment in usage],
        "account": {
            "github_id": user.github_id,
            "login": user.login,
            "name": user.name,
            "avatar_url": user.avatar_url,
            "created_at": user.created_at.isoformat(),
        },
        "repositories": [{"full_name": item.full_name} for item in repositories],
        "sites": [{"host": item.host, "verified": item.verified_at is not None} for item in sites],
        "scans": [
            {
                **scan_summary(scan),
                "findings": [finding_data(row) for row in findings_of(db, user, scan)],
            }
            for scan in scans
        ],
    }
    return JSONResponse(
        data, headers={"Content-Disposition": 'attachment; filename="meus-dados.json"'}
    )


@router.delete("")
def remove(app: AppServices, db: Database, user: CurrentUser) -> JSONResponse:
    """Apaga a conta e tudo que é dela, e retira a autorização no GitHub."""
    token = decrypt(app.settings.encryption_key, user.token) if user.token else None
    db.execute(delete(User).where(User.id == user.id))
    db.commit()
    if token:
        app.github.revoke(token)
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE)
    return response
