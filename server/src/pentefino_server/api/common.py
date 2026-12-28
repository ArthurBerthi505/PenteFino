"""Regras comuns às rotas. Todo acesso a dado de usuário passa por `owned`."""

from datetime import timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from pentefino.core.models import Severity
from pentefino_server.api.deps import Services
from pentefino_server.models import (
    ACTIVE,
    FAILED,
    QUEUED,
    RUNNING,
    FindingRow,
    Repository,
    Scan,
    ScanUsage,
    Site,
    User,
    now,
)

HISTORY_LIMIT = 30
MAX_ACTIVE_SCANS = 3


def owned[Row: (Repository, Site, Scan)](
    db: Session, model: type[Row], identifier: int, user: User
) -> Row:
    """A linha, se for do usuário. A de outra pessoa responde igual a uma que não existe."""
    row = db.scalar(select(model).where(model.id == identifier, model.user_id == user.id))
    if row is None:
        raise HTTPException(404, "não encontrado")
    return row


def lock_user(db: Session, user: User) -> None:
    """Uma alteração por vez para o mesmo usuário, até o commit, para contar e gravar sem corrida.

    O `UPDATE` que não muda nada trava a linha no PostgreSQL e o banco inteiro no SQLite.
    """
    db.execute(update(User).where(User.id == user.id).values(github_id=User.github_id))


def expire_stale(db: Session, user: User, timeout: int) -> None:
    """Marca como falha o que ficou parado: worker derrubado ou fila parada."""
    running_since = now() - timedelta(seconds=timeout * 3 + 300)
    queued_since = now() - timedelta(hours=2)
    db.execute(
        update(Scan)
        .where(
            Scan.user_id == user.id,
            or_(
                (Scan.status == RUNNING) & (Scan.started_at < running_since),
                (Scan.status == QUEUED) & (Scan.created_at < queued_since),
            ),
        )
        .values(status=FAILED, finished_at=now(), error="a análise não terminou; tente de novo")
    )
    db.commit()


def start_scan(
    db: Session,
    app: Services,
    user: User,
    *,
    repository: Repository | None = None,
    site: Site | None = None,
) -> Scan:
    expire_stale(db, user, app.settings.scan_timeout)
    lock_user(db, user)
    mine = select(func.count()).select_from(Scan).where(Scan.user_id == user.id)
    same = (
        Scan.repository_id == repository.id
        if repository is not None
        else Scan.site_id == (site.id if site else None)
    )
    if db.scalar(mine.where(same, Scan.status.in_(ACTIVE))):
        raise HTTPException(409, "já há uma análise em andamento para este alvo")
    if (db.scalar(mine.where(Scan.status.in_(ACTIVE))) or 0) >= MAX_ACTIVE_SCANS:
        raise HTTPException(429, "espere as análises em andamento terminarem")
    used = ScanUsage.user_id == user.id
    db.execute(delete(ScanUsage).where(used, ScanUsage.created_at <= now() - timedelta(hours=1)))
    recent = db.scalar(select(func.count()).select_from(ScanUsage).where(used)) or 0
    if recent >= app.settings.scans_per_hour:
        raise HTTPException(429, "limite de análises por hora atingido")

    scan = Scan(
        user_id=user.id,
        repository_id=repository.id if repository else None,
        site_id=site.id if site else None,
        target=repository.full_name if repository else (site.host if site else ""),
    )
    db.add_all([scan, ScanUsage(user_id=user.id)])
    db.commit()
    try:
        app.queue.enqueue(scan.id)
    except Exception:
        scan.status, scan.finished_at = FAILED, now()
        scan.error = "não foi possível colocar a análise na fila"
        db.commit()
        raise HTTPException(503, scan.error) from None
    db.refresh(scan)
    return scan


def scan_summary(scan: Scan) -> dict[str, Any]:
    return {
        "id": scan.id,
        "target": scan.target,
        "kind": "site" if scan.site_id else "repository",
        "status": scan.status,
        "created_at": scan.created_at.isoformat(),
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "grade": scan.grade,
        "score": scan.score,
        "partial": scan.partial,
        "counts": scan.counts,
        "error": scan.error,
    }


def history(
    db: Session, user: User, *, repository_id: int | None = None, site_id: int | None = None
) -> list[dict[str, Any]]:
    """As últimas análises de um alvo, da mais nova para a mais antiga."""
    target = (
        Scan.repository_id == repository_id
        if repository_id is not None
        else Scan.site_id == site_id
    )
    scans = db.scalars(
        select(Scan)
        .where(Scan.user_id == user.id, target)
        .order_by(Scan.id.desc())
        .limit(HISTORY_LIMIT)
    )
    return [scan_summary(scan) for scan in scans]


def finding_data(row: FindingRow) -> dict[str, Any]:
    return {
        "id": row.code,
        "rule_id": row.rule_id,
        "title": row.title,
        "severity": Severity(row.severity).name.lower(),
        "path": row.path,
        "line": row.line,
        "snippet": row.snippet,
        "explanation": row.explanation,
        "remediation": row.remediation,
        "example": row.example,
        "reference": row.reference,
        "commit": row.commit,
        "commit_date": row.commit_date,
        "current": row.current,
    }


def findings_of(db: Session, user: User, scan: Scan) -> list[FindingRow]:
    return list(
        db.scalars(
            select(FindingRow)
            .where(FindingRow.scan_id == scan.id, FindingRow.user_id == user.id)
            .order_by(FindingRow.severity.desc(), FindingRow.current.desc(), FindingRow.id)
        )
    )
