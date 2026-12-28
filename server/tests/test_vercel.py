"""A variante para a Vercel: configuração, análise no sandbox e trabalho depois da resposta.

O sandbox é de mentira (registra os comandos), mas o pacote enviado a ele é extraído e roda de
verdade, com a CLI, sobre uma pasta.
"""

import asyncio
import inspect
import io
import json
import os
import subprocess
import sys
import tarfile
from collections.abc import Awaitable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from vercel.cache.context import set_context
from vercel.sandbox.sync import SyncSandbox

from conftest import FAKE_AWS_KEY, Platform
from pentefino_server import queue, vercel_build, vercel_scan
from pentefino_server.app import CSRF_HEADER, create_app
from pentefino_server.clone import ScanFailed
from pentefino_server.config import ConfigError, Settings

REPORT = {"findings": [], "files_scanned": 3}


@dataclass
class Result:
    returncode: int = 0
    stdout: bytes = b""
    stderr: bytes = b""


@dataclass
class FakeBox:
    codes: dict[str, int] = field(default_factory=dict)
    report: bytes = json.dumps(REPORT).encode()
    size: int | None = None
    commands: list[tuple[str, list[str], dict[str, Any]]] = field(default_factory=list)
    files: dict[str, bytes] = field(default_factory=dict)
    policies: list[Any] = field(default_factory=list)
    closed: bool = False

    @property
    def fs(self) -> "FakeBox":
        return self

    def write_bytes(self, path: str, data: bytes) -> None:
        self.files[path] = data

    def read_bytes(self, path: str) -> bytes:
        return self.report

    def run_command(self, command: str, args: list[str], **options: Any) -> Result:
        # Só o que o SDK aceita: um argumento a mais passaria aqui e falharia lá.
        inspect.signature(SyncSandbox.run_command).bind(self, command, args, **options)
        self.commands.append((command, args, options))
        if command == "stat":
            return Result(stdout=str(self.size or len(self.report)).encode())
        key = "scan" if "scan" in args else "clone" if "clone" in args else command
        return Result(self.codes.get(key, 0))

    def update(self, *, network_policy: Any) -> None:
        self.policies.append((len(self.commands), network_policy))

    def __enter__(self) -> "FakeBox":
        return self

    def __exit__(self, *error: object) -> None:
        self.closed = True


def scan(box: FakeBox, **options: Any) -> dict[str, Any]:
    def create(timeout: float, policy: Any) -> FakeBox:
        box.policies.append((0, policy))
        return box

    return vercel_scan.scan_repository(
        "https://github.com/ana/loja.git", timeout=60, create=create, **options
    )


def test_the_network_shrinks_before_the_analysis() -> None:
    box = FakeBox()
    assert scan(box) == REPORT
    assert box.closed
    assert [command for command, _, _ in box.commands] == [
        "mkdir",
        "tar",
        "python3",
        "git",
        "python3",
        "stat",
    ]
    (_, setup), (at, analysis) = box.policies
    assert sorted(setup.allow) == ["files.pythonhosted.org", "github.com", "pypi.org"]
    assert sorted(analysis.allow) == ["api.osv.dev"]
    assert at == 4, "a rede precisa encolher depois do clone e antes da análise"
    clone = box.commands[3]
    assert "core.symlinks=false" in clone[1]
    assert clone[2]["env"]["GIT_ALLOW_PROTOCOL"] == "https"
    assert all(0 < options["kill_after"] <= 60 for _, _, options in box.commands)
    install = box.commands[2][1]
    assert "--require-hashes" in install


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"codes": {"clone": 128}}, "não foi possível clonar"),
        ({"codes": {"scan": 2}}, "a análise falhou"),
        ({"codes": {"python3": 1}}, "instalar a CLI"),
        ({"size": 31 * 1024**2}, "grande demais"),
        ({"report": b"nada"}, "ambiente isolado falhou"),
    ],
)
def test_failures_reach_the_user_and_destroy_the_box(changes: dict[str, Any], message: str) -> None:
    box = FakeBox(**changes)
    with pytest.raises(ScanFailed, match=message):
        scan(box)
    assert box.closed


def test_an_incomplete_or_critical_scan_still_has_a_report() -> None:
    for code in (1, 3):
        assert scan(FakeBox(codes={"scan": code})) == REPORT


def test_the_total_time_limit() -> None:
    box = FakeBox()
    with pytest.raises(ScanFailed, match="tempo limite"):
        vercel_scan.scan_repository("https://x.invalid/a.git", timeout=0, create=lambda *_: box)
    assert box.closed
    assert box.commands == []


def test_a_broken_service_is_not_shown_to_the_user() -> None:
    def create(*_: Any) -> FakeBox:
        raise RuntimeError("token abc recusado")

    with pytest.raises(ScanFailed, match="ambiente isolado falhou") as error:
        vercel_scan.scan_repository("https://x.invalid/a.git", timeout=60, create=create)
    assert "token" not in str(error.value)


def test_the_uploaded_package_runs_the_real_cli(tmp_path: Path) -> None:
    lib = tmp_path / "lib"
    with tarfile.open(fileobj=io.BytesIO(vercel_scan.cli_archive())) as archive:
        archive.extractall(lib, filter="data")
    project = tmp_path / "codigo"
    project.mkdir()
    (project / "config.py").write_text(f'AWS = "{FAKE_AWS_KEY}"\n', encoding="utf-8")
    probe = "import pentefino, sys; print(pentefino.__file__); "
    probe += "from pentefino.cli import app; app(args=sys.argv[1:])"
    done = subprocess.run(
        [sys.executable, "-X", "utf8", "-c", probe, "scan", str(project), "--format", "json"],
        env={**os.environ, "PYTHONPATH": str(lib), "PYTHONSAFEPATH": "1"},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    used, _, output = done.stdout.partition("\n")
    assert Path(used).is_relative_to(lib), "rodou o pacote instalado, não o enviado"
    assert done.returncode == 1, done.stderr
    assert json.loads(output)["findings"][0]["severity"] == "critical"


def test_the_pinned_dependencies_cover_the_cli() -> None:
    pinned = vercel_scan.REQUIREMENTS.read_text(encoding="utf-8")
    for name in ("httpcore", "httpx", "packaging", "pathspec", "pyyaml", "rich", "typer"):
        assert f"\n{name}==" in pinned
    assert "--hash=sha256:" in pinned


VERCEL = {
    "VERCEL": "1",
    "DATABASE_URL": "postgres://u:p@banco.neon.tech/app",
    "VERCEL_PROJECT_PRODUCTION_URL": "pentefino.vercel.app",
}


def test_settings_on_vercel() -> None:
    settings = Settings.from_env(VERCEL)
    assert settings.vercel
    assert settings.database_url == VERCEL["DATABASE_URL"]
    assert settings.base_url == "https://pentefino.vercel.app"
    assert settings.scan_timeout == 240
    chosen = Settings.from_env(
        VERCEL | {"PENTEFINO_BASE_URL": "https://meu.dominio/", "PENTEFINO_SCAN_TIMEOUT": "90"}
    )
    assert (chosen.base_url, chosen.scan_timeout) == ("https://meu.dominio", 90)
    # Fora da Vercel, `DATABASE_URL` de outro programa não é usada.
    assert Settings.from_env({"DATABASE_URL": "postgres://x"}).database_url.startswith("sqlite")


def test_vercel_needs_a_real_database() -> None:
    with pytest.raises(ConfigError, match="DATABASE_URL"):
        Settings.from_env({"VERCEL": "1"})


def test_the_build_only_migrates_production(monkeypatch: pytest.MonkeyPatch) -> None:
    upgraded: list[str] = []
    monkeypatch.setattr(vercel_build, "upgrade", upgraded.append)
    monkeypatch.setenv("DATABASE_URL", "postgres://agrupado")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", "postgres://direto")
    monkeypatch.setenv("VERCEL_ENV", "preview")
    vercel_build.main()
    assert upgraded == []
    monkeypatch.setenv("VERCEL_ENV", "production")
    vercel_build.main()
    assert upgraded == ["postgres://direto"]


def test_the_scan_runs_after_the_response(
    platform: Platform, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Como o runtime da Vercel: ele registra o `wait_until` antes de chamar o app."""
    pending: list[Awaitable[object]] = []
    box = FakeBox()
    monkeypatch.setattr(vercel_scan, "_create_box", lambda timeout, policy: box)
    settings = Settings(**{**_values(platform.settings), "vercel": True})
    services = platform.app.state.services
    app = create_app(
        settings, sessions=platform.sessions, github=services.github, verifier=services.verifier
    )
    assert isinstance(app.state.services.queue, queue.BackgroundQueue)

    async def runtime(scope: Any, receive: Any, send: Any) -> None:
        set_context(wait_until=pending.append)
        await app(scope, receive, send)

    client = TestClient(runtime, headers={CSRF_HEADER: "1"}, follow_redirects=False)
    client.cookies = platform.client("ana").cookies
    added = client.post("/api/repositories", json={"full_name": "ana/loja"}).json()
    started = client.post(f"/api/repositories/{added['id']}/scans")
    assert started.status_code == 202
    assert started.json()["status"] == "queued"
    assert box.commands == [] and len(pending) == 1

    async def drain() -> None:
        await pending[0]

    asyncio.run(drain())
    assert client.get(f"/api/scans/{started.json()['id']}").json()["status"] == "done"
    assert any("https://github.com/ana/loja.git" in args for _, args, _ in box.commands)


def _values(settings: Settings) -> dict[str, Any]:
    return {name: getattr(settings, name) for name in settings.__slots__}
