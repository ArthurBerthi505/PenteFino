"""Executa uma análise e grava só os achados.

Recebe apenas o número da análise. Não precisa do token de ninguém: os repositórios são públicos.
Com Redis, rode `rq worker --url "$PENTEFINO_REDIS_URL" pentefino`.
"""

import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import update
from sqlalchemy.orm import Session

from pentefino.core import scoring
from pentefino.core.models import Finding, ScanResult, Severity
from pentefino.scanners import web_headers
from pentefino_server import clone, logs
from pentefino_server.config import Settings
from pentefino_server.db import SessionFactory, make_session_factory
from pentefino_server.domains import Verifier
from pentefino_server.models import (
    DONE,
    FAILED,
    QUEUED,
    RUNNING,
    FindingRow,
    Repository,
    Scan,
    Site,
    now,
)

MAX_FINDINGS = 1000
MAX_WARNINGS = 20

RepositoryScanner = Callable[[str], dict[str, Any]]
SiteScanner = Callable[[str], ScanResult]


def _check_site(host: str) -> ScanResult:
    # `allow_private=False`: um domínio não consegue apontar o worker para a rede interna.
    # `within`: nem mandar o worker analisar o site de outra pessoa com um redirecionamento.
    return web_headers.check(host, allow_private=False, within=host)


@dataclass(slots=True)
class Worker:
    settings: Settings
    sessions: SessionFactory
    repositories: RepositoryScanner | None = None
    sites: SiteScanner = _check_site
    verifier: Verifier = field(default_factory=Verifier)

    def run(self, scan_id: int) -> None:
        with self.sessions() as db:
            # Só um worker consegue passar a análise de "na fila" para "rodando".
            claimed = db.execute(
                update(Scan)
                .where(Scan.id == scan_id, Scan.status == QUEUED)
                .values(status=RUNNING, started_at=now())
            )
            db.commit()
            if not claimed.rowcount:  # type: ignore[attr-defined]
                return

        started = time.monotonic()
        try:
            findings, details = self._execute(scan_id)
        except clone.ScanFailed as error:
            self._fail(scan_id, str(error))
        except Exception:
            logs.log.exception("erro na análise", extra={"scan_id": scan_id})
            self._fail(scan_id, "erro interno; tente de novo")
        else:
            self._save(scan_id, findings, details)
        finally:
            seconds = round(time.monotonic() - started, 1)
            logs.log.info("análise encerrada", extra={"scan_id": scan_id, "seconds": seconds})

    def _execute(self, scan_id: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        with self.sessions() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                raise clone.ScanFailed("a análise foi apagada")
            repository = db.get(Repository, scan.repository_id) if scan.repository_id else None
            site = db.get(Site, scan.site_id) if scan.site_id else None

        if repository is not None:
            return self._repository(repository.full_name)
        if site is not None:
            return self._site(site)
        raise clone.ScanFailed("o alvo da análise foi apagado")

    def _repository(self, full_name: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if self.repositories is not None:
            report = self.repositories(full_name)
        else:
            url = f"{self.settings.git_url}/{full_name}.git"
            report = clone.scan_repository(url, timeout=self.settings.scan_timeout)
        details = {
            key: report.get(key)
            for key in ("files_scanned", "commits_scanned", "dependencies_checked", "incomplete")
        }
        details["warnings"] = report.get("warnings", [])[:MAX_WARNINGS]
        details["ignored"] = len(report.get("ignored", []))
        details["skipped"] = len(report.get("skipped", []))
        return report.get("findings", []), details

    def _site(self, site: Site) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        # O domínio pode ter mudado de dono desde o cadastro.
        if not self.verifier.verify(site.host, site.token):
            with self.sessions() as db:
                db.execute(update(Site).where(Site.id == site.id).values(verified_at=None))
                db.commit()
            raise clone.ScanFailed("a prova de controle do domínio não foi mais encontrada")
        result = self.sites(site.host)
        details = {
            "url": result.url,
            "incomplete": result.incomplete,
            "warnings": result.warnings[:MAX_WARNINGS],
        }
        return [finding.to_dict() for finding in result.findings], details

    def _fail(self, scan_id: int, message: str) -> None:
        with self.sessions() as db:
            db.execute(
                update(Scan)
                .where(Scan.id == scan_id)
                .values(status=FAILED, finished_at=now(), error=message[:500])
            )
            db.commit()

    def _save(self, scan_id: int, findings: list[dict[str, Any]], details: dict[str, Any]) -> None:
        with self.sessions() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return  # o alvo ou a conta foram excluídos enquanto a análise rodava
            _store(db, scan, findings, details)
            db.commit()


def _store(
    db: Session, scan: Scan, findings: list[dict[str, Any]], details: dict[str, Any]
) -> None:
    severities = [Severity[str(item["severity"]).upper()] for item in findings]
    # A nota considera todos os achados, mesmo os que não couberem no banco.
    result = ScanResult(
        findings=[
            Finding(str(item["rule_id"]), "", severity, "", 0, "", "", "")
            for item, severity in zip(findings, severities, strict=True)
        ],
        files_scanned=details.get("files_scanned") or 0,
        url=details.get("url"),
        incomplete=bool(details.get("incomplete")),
    )
    grade = scoring.grade(result)
    if len(findings) > MAX_FINDINGS:
        warning = f"Só os {MAX_FINDINGS} achados mais graves de {len(findings)} foram guardados."
        details["warnings"] = [*details.get("warnings", []), warning]

    ordered = sorted(zip(findings, severities, strict=True), key=lambda pair: -pair[1])[
        :MAX_FINDINGS
    ]
    db.add_all(
        FindingRow(
            scan_id=scan.id,
            user_id=scan.user_id,
            code=item["id"],
            rule_id=item["rule_id"],
            title=item["title"][:300],
            severity=int(severity),
            path=item["path"],
            line=item["line"],
            snippet=item["snippet"],
            explanation=item["explanation"],
            remediation=item["remediation"],
            example=item.get("example"),
            reference=item.get("reference"),
            commit=item.get("commit"),
            commit_date=item.get("commit_date"),
            current=item.get("current", True),
        )
        for item, severity in ordered
    )
    scan.status = DONE
    scan.finished_at = now()
    scan.grade = grade.letter if grade else None
    scan.score = grade.score if grade else None
    scan.partial = bool(grade and grade.partial)
    scan.counts = {s.name.lower(): n for s, n in Counter(severities).items()}
    scan.details = details


def run_scan_job(scan_id: int) -> None:
    """Ponto de entrada do RQ."""
    settings = Settings.from_env()
    logs.setup(settings)
    Worker(settings, make_session_factory(settings.database_url)).run(scan_id)
