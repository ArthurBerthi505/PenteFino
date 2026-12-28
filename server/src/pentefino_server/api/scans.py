"""Relatórios e explicações."""

from dataclasses import dataclass
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from pentefino.core.models import Finding, ScanResult, Severity, SkippedFile
from pentefino.reporters import html_report, markdown_report
from pentefino_server.api.common import (
    expire_stale,
    finding_data,
    findings_of,
    owned,
    scan_summary,
)
from pentefino_server.api.deps import AppServices, CurrentUser, Database
from pentefino_server.explain import ExplanationUnavailable, explanation_for
from pentefino_server.models import DONE, FindingRow, Scan

router = APIRouter(prefix="/api")


@dataclass(frozen=True, slots=True)
class StoredFinding(Finding):
    """Achado lido do banco. O `id` é o que a análise calculou."""

    code: str = ""

    @property
    def id(self) -> str:
        return self.code


def _result(scan: Scan, rows: list[FindingRow]) -> ScanResult:
    """O resultado como a CLI o teria, para reaproveitar os relatórios dela."""
    details = scan.details
    return ScanResult(
        findings=[
            StoredFinding(
                **{
                    key: value
                    for key, value in finding_data(row).items()
                    if key not in ("id", "severity")
                },
                severity=Severity(row.severity),
                code=row.code,
            )
            for row in rows
        ],
        files_scanned=details.get("files_scanned") or 0,
        commits_scanned=details.get("commits_scanned"),
        dependencies_checked=details.get("dependencies_checked"),
        warnings=details.get("warnings", []),
        ignored=[StoredFinding("", "", Severity.INFO, "", 0, "", "", "")]
        * (details.get("ignored") or 0),
        skipped=[SkippedFile("", "")] * (details.get("skipped") or 0),
        incomplete=bool(details.get("incomplete")),
        url=details.get("url"),
    )


@router.get("/scans/{identifier}")
def show(identifier: int, app: AppServices, db: Database, user: CurrentUser) -> dict[str, Any]:
    expire_stale(db, user, app.settings.scan_timeout)
    scan = owned(db, Scan, identifier, user)
    return {
        **scan_summary(scan),
        "repository_id": scan.repository_id,
        "site_id": scan.site_id,
        "details": scan.details,
        "findings": [finding_data(row) for row in findings_of(db, user, scan)],
    }


@router.get("/scans/{identifier}/export")
def export(
    identifier: int,
    db: Database,
    user: CurrentUser,
    format: Literal["html", "markdown"] = "html",
) -> Response:
    """Relatório para enviar ou imprimir em PDF."""
    scan = owned(db, Scan, identifier, user)
    if scan.status != DONE:
        raise HTTPException(409, "a análise ainda não terminou")
    result = _result(scan, findings_of(db, user, scan))
    headers = {}
    if format == "html":
        day = scan.created_at.date()
        content = html_report.render(result, scan.target, today=day)
        media, extension = "text/html; charset=utf-8", "html"
        headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
        )
    else:
        content = markdown_report.render(result)
        media, extension = "text/markdown; charset=utf-8", "md"
    headers["Content-Disposition"] = f'attachment; filename="pentefino-{scan.id}.{extension}"'
    return Response(content, media_type=media, headers=headers)


@router.post("/rules/{rule_id}/explanation")
def explain(rule_id: str, app: AppServices, db: Database, user: CurrentUser) -> dict[str, str]:
    if not app.settings.explanations:
        raise HTTPException(404, "as explicações detalhadas estão desligadas neste servidor")
    try:
        found = explanation_for(db, rule_id, app.explainer, user.id)
    except KeyError:
        raise HTTPException(404, "regra desconhecida") from None
    except ExplanationUnavailable as error:
        raise HTTPException(503, str(error)) from None
    return {"rule_id": rule_id, "text": found.text, "model": found.model}
