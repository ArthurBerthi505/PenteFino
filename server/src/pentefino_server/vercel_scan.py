"""Clona e analisa dentro de um Vercel Sandbox: uma máquina virtual descartável, sem segredo nenhum.

A função da Vercel guarda a chave que cifra os tokens e o acesso ao banco. Por isso o código que não
é confiável nunca chega perto dela: o sandbox baixa, analisa, devolve só o relatório e é destruído.
A rede dele é uma lista de domínios permitidos, que encolhe antes da análise.
"""

import io
import json
import tarfile
import time
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from vercel.sandbox import NetworkPolicy
from vercel.sandbox.sync import create_sandbox

import pentefino
from pentefino_server import logs
from pentefino_server.clone import MAX_REPORT_BYTES, ScanFailed

REQUIREMENTS = Path(__file__).with_name("sandbox-requirements.txt")
"""As dependências da CLI, com versões e hashes. Gerado por `uv pip compile` (veja o topo)."""

# Para instalar e clonar. O banco de falhas do OSV só é liberado, e só ele, na hora da análise.
SETUP_HOSTS = ("github.com", "pypi.org", "files.pythonhosted.org")
SCAN_HOSTS = ("api.osv.dev",)

_WORK = "/tmp/pentefino"  # noqa: S108 - dentro do sandbox descartável, não desta máquina
_LATE = "a análise passou do tempo limite"

# `Any`: o tipo do SDK é grande e os testes usam uma caixa de mentira.
CreateBox = Callable[[float, NetworkPolicy], AbstractContextManager[Any]]


def _policy(hosts: Sequence[str]) -> NetworkPolicy:
    return NetworkPolicy.custom(allow={host: () for host in hosts})


def _create_box(timeout: float, policy: NetworkPolicy) -> AbstractContextManager[Any]:
    return create_sandbox(
        execution_time_limit=int(timeout) + 30, network_policy=policy, persistent=False
    )


def cli_archive() -> bytes:
    """O pacote `pentefino` que está rodando aqui, para o sandbox usar a mesma versão."""
    package = Path(pentefino.__file__).parent
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(package.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                name = Path("pentefino", path.relative_to(package)).as_posix()
                archive.add(path, arcname=name)
    return buffer.getvalue()


class _Session:
    def __init__(self, box: Any, deadline: float) -> None:
        self.box = box
        self.deadline = deadline

    def run(
        self,
        command: str,
        args: Sequence[str],
        failure: str,
        *,
        env: dict[str, str] | None = None,
        accepted: Sequence[int] = (0,),
    ) -> Any:
        """Roda um comando dentro do que resta do prazo total."""
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise ScanFailed(_LATE)
        result = self.box.run_command(
            command, list(args), env=env, kill_after=left, capture_output=True
        )
        if result.returncode not in accepted:
            if time.monotonic() >= self.deadline:
                raise ScanFailed(_LATE)
            tail = (result.stderr or b"")[-500:].decode("utf-8", "replace")
            logs.log.warning("comando do sandbox falhou: %s: %s", command, tail)
            raise ScanFailed(failure)
        return result


def _prepare(session: _Session) -> None:
    session.run("mkdir", ["-p", f"{_WORK}/lib", f"{_WORK}/vazia"], "falha ao preparar o ambiente")
    session.box.fs.write_bytes(f"{_WORK}/cli.tar.gz", cli_archive())
    session.box.fs.write_bytes(f"{_WORK}/requirements.txt", REQUIREMENTS.read_bytes())
    session.run(
        "tar", ["-xzf", f"{_WORK}/cli.tar.gz", "-C", f"{_WORK}/lib"], "falha ao copiar a CLI"
    )
    session.run(
        "python3",
        [
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "--require-hashes",
            "--target",
            f"{_WORK}/lib",
            "-r",
            f"{_WORK}/requirements.txt",
        ],
        "falha ao instalar a CLI no ambiente isolado",
    )


def _clone(session: _Session, url: str) -> None:
    session.run(
        "git",
        [
            "-c",
            "core.symlinks=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            f"core.hooksPath={_WORK}/vazia",
            "-c",
            "credential.helper=",
            "clone",
            "--quiet",
            "--no-recurse-submodules",
            f"--template={_WORK}/vazia",
            "--",
            url,
            f"{_WORK}/codigo",
        ],
        "não foi possível clonar o repositório",
        env={
            "GIT_ALLOW_PROTOCOL": "https",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
        },
    )


def _analyze(session: _Session) -> dict[str, Any]:
    output = f"{_WORK}/relatorio.json"
    # 1 é "achou falha crítica" e 3 é "ficou incompleta": os dois têm relatório.
    session.run(
        "python3",
        [
            "-X",
            "utf8",
            "-m",
            "pentefino",
            "scan",
            f"{_WORK}/codigo",
            "--format",
            "json",
            "--output",
            output,
        ],
        "a análise falhou",
        env={"PYTHONPATH": f"{_WORK}/lib", "PYTHONSAFEPATH": "1"},
        accepted=(0, 1, 3),
    )
    size = session.run("stat", ["-c%s", output], "a análise falhou").stdout.strip()
    if int(size) > MAX_REPORT_BYTES:
        raise ScanFailed("o relatório ficou grande demais")
    report: dict[str, Any] = json.loads(session.box.fs.read_bytes(output))
    return report


def scan_repository_named(git_url: str, full_name: str, *, timeout: float) -> dict[str, Any]:
    """A forma que o worker chama: só com o nome `dono/repositório`."""
    return scan_repository(f"{git_url}/{full_name}.git", timeout=timeout)


def scan_repository(url: str, *, timeout: float, create: CreateBox | None = None) -> dict[str, Any]:
    """Cria o sandbox, clona, analisa e destrói tudo."""
    deadline = time.monotonic() + timeout
    try:
        with (create or _create_box)(timeout, _policy(SETUP_HOSTS)) as box:
            session = _Session(box, deadline)
            _prepare(session)
            _clone(session, url)
            box.update(network_policy=_policy(SCAN_HOSTS))
            return _analyze(session)
    except ScanFailed:
        raise
    except Exception:
        logs.log.exception("falha no sandbox")
        raise ScanFailed("o ambiente isolado falhou; tente de novo") from None
