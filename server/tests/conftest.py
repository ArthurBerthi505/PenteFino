"""Plataforma inteira em memória: GitHub, fila e prova de domínio são de mentira."""

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from pentefino.core import engine
from pentefino.core.models import ScanResult
from pentefino.reporters import json_report
from pentefino_server.app import CSRF_HEADER, create_app
from pentefino_server.config import Settings
from pentefino_server.db import SessionFactory, make_session_factory
from pentefino_server.domains import Verifier
from pentefino_server.explain import Explainer
from pentefino_server.github import GitHub
from pentefino_server.migrate import upgrade
from pentefino_server.worker import Worker

# Montada em partes para não parecer uma chave de verdade em uma varredura.
FAKE_AWS_KEY = "AKIA" + "Q7XJ4N2KPLM9" + "RTVW"


def repository(number: int, full_name: str, **changes: Any) -> dict[str, Any]:
    return {
        "id": number,
        "full_name": full_name,
        "private": False,
        "size": 120,
        "permissions": {"admin": False, "push": True},
        **changes,
    }


@dataclass
class FakeGitHub:
    """Quem entra com o código `ana` é a Ana; com `bia`, a Bia."""

    repositories: dict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: {
            "ana": [
                repository(1, "ana/loja"),
                repository(2, "ana/segredo", private=True),
                repository(3, "outro/projeto", permissions={"pull": True}),
            ],
            "bia": [repository(4, "bia/blog")],
        }
    )
    revoked: list[str] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/login/oauth/access_token":
            code = json.loads(request.content)["code"]
            if code not in self.repositories:
                return httpx.Response(200, json={"error": "bad_verification_code"})
            return httpx.Response(200, json={"access_token": f"token-{code}"})
        if path.startswith("/applications/"):
            self.revoked.append(json.loads(request.content)["access_token"])
            return httpx.Response(204)

        login = request.headers.get("authorization", "").removeprefix("Bearer token-")
        if login not in self.repositories:
            return httpx.Response(401)
        if path == "/user":
            number = list(self.repositories).index(login) + 100
            return httpx.Response(200, json={"id": number, "login": login, "name": None})
        if path == "/user/repos":
            return httpx.Response(200, json=self.repositories[login])
        full_name = path.removeprefix("/repos/")
        for items in self.repositories.values():
            for item in items:
                if item["full_name"] == full_name:
                    return httpx.Response(200, json=item)
        return httpx.Response(404)


class ListQueue:
    """Guarda as análises; o teste decide quando rodar."""

    def __init__(self) -> None:
        self.waiting: list[int] = []
        self.worker: Worker | None = None
        self.immediate = True

    def enqueue(self, scan_id: int) -> None:
        if self.immediate and self.worker:
            self.worker.run(scan_id)
        else:
            self.waiting.append(scan_id)


@dataclass
class Platform:
    settings: Settings
    sessions: SessionFactory
    github: FakeGitHub
    queue: ListQueue
    worker: Worker
    app: Any
    txt: dict[str, list[str]]

    def client(self, login: str | None = None) -> TestClient:
        client = TestClient(self.app, headers={CSRF_HEADER: "1"}, follow_redirects=False)
        if login:
            start = client.get("/api/auth/login")
            state = httpx.URL(start.headers["location"]).params["state"]
            done = client.get("/api/auth/callback", params={"code": login, "state": state})
            assert done.headers["location"].endswith("/painel")
        return client


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{(tmp_path / 'banco.db').as_posix()}",
        encryption_key=Fernet.generate_key().decode(),
        github_client_id="id-do-app",
        github_client_secret="x" * 8,
    )


@pytest.fixture
def report(tmp_path: Path) -> dict[str, Any]:
    """Um relatório de verdade da CLI, sobre uma pasta com uma falha crítica e outra alta."""
    project = tmp_path / "projeto"
    project.mkdir()
    (project / "config.py").write_text(f'AWS = "{FAKE_AWS_KEY}"\n', encoding="utf-8")
    (project / "app.py").write_text("import pickle\npickle.loads(dados)\n", encoding="utf-8")
    result: ScanResult = engine.scan(project, dependencies=False, history=False)
    data: dict[str, Any] = json.loads(json_report.render(result))
    return data


@pytest.fixture
def platform(settings: Settings, report: dict[str, Any]) -> Iterator[Platform]:
    upgrade(settings.database_url)
    sessions = make_session_factory(settings.database_url)
    fake = FakeGitHub()
    txt: dict[str, list[str]] = {}
    verifier = Verifier(
        txt=lambda name: txt.get(name, []),
        transport=httpx.MockTransport(lambda request: httpx.Response(404)),
        resolver=lambda host, port: ["93.184.215.14"],
    )
    queue = ListQueue()
    worker = Worker(settings, sessions, repositories=lambda name: report, verifier=verifier)
    queue.worker = worker
    app = create_app(
        settings,
        sessions=sessions,
        github=GitHub(settings, transport=httpx.MockTransport(fake)),
        queue=queue,
        verifier=verifier,
        explainer=Explainer(),
    )
    yield Platform(settings, sessions, fake, queue, worker, app, txt)
    sessions.kw["bind"].dispose()
