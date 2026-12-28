"""Clona um repositório que não é confiável e roda a análise sobre ele.

Nada do repositório é executado: o git não roda hooks nem filtros, não cria links simbólicos e só
fala HTTPS. A análise acontece em outro processo, sem as variáveis de ambiente do worker.
"""

import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pentefino.core.git_history import HistoryUnavailableError, find_git

MAX_REPORT_BYTES = 30 * 1024**2
_KEPT_VARIABLES = ("PATH", "SYSTEMROOT", "COMSPEC", "PATHEXT", "SSL_CERT_FILE", "SSL_CERT_DIR")


class ScanFailed(Exception):
    """A análise não pôde ser feita. A mensagem vai para o usuário."""


def clean_environment(home: Path) -> dict[str, str]:
    """Ambiente sem os segredos do worker (banco, fila)."""
    environment = {name: os.environ[name] for name in _KEPT_VARIABLES if name in os.environ}
    for name in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"):
        environment[name] = str(home)
    return environment


def _kill(process: "subprocess.Popen[bytes]") -> None:
    if sys.platform != "win32":
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    process.kill()
    process.wait()


def _run(
    command: Sequence[str], *, cwd: Path, env: Mapping[str, str], timeout: float, late: str
) -> int:
    with subprocess.Popen(  # noqa: S603 - argumentos montados aqui, sem shell
        list(command),
        cwd=cwd,
        env=dict(env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            return process.wait(timeout)
        except subprocess.TimeoutExpired:
            _kill(process)
            raise ScanFailed(late) from None


def clone(url: str, destination: Path, *, home: Path, timeout: float, protocol: str) -> None:
    try:
        git = find_git()
    except HistoryUnavailableError as error:
        raise ScanFailed(str(error)) from None
    empty = home / "vazia"
    empty.mkdir(exist_ok=True)
    env = clean_environment(home) | {
        "GIT_ALLOW_PROTOCOL": protocol,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    if sys.platform != "win32":
        # No Windows a configuração do sistema é quem diz onde estão os certificados.
        env["GIT_CONFIG_NOSYSTEM"] = "1"
    command = [
        git,
        "-c",
        "core.symlinks=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={empty}",
        "-c",
        "credential.helper=",
        "clone",
        "--quiet",
        "--no-recurse-submodules",
        f"--template={empty}",
        "--",
        url,
        str(destination),
    ]
    late = "o clone passou do tempo limite"
    if _run(command, cwd=home, env=env, timeout=timeout, late=late):
        raise ScanFailed("não foi possível clonar o repositório")


def analyze(folder: Path, *, home: Path, timeout: float) -> dict[str, Any]:
    """O relatório JSON da CLI para a pasta clonada."""
    output = home / "relatorio.json"
    command = [
        sys.executable,
        # Isolado: nada da pasta atual nem do ambiente entra nos imports.
        "-I",
        "-X",
        "utf8",
        "-m",
        "pentefino_server.sandbox",
        "scan",
        str(folder),
        "--format",
        "json",
        "--output",
        str(output),
    ]
    late = "a análise passou do tempo limite"
    code = _run(command, cwd=home, env=clean_environment(home), timeout=timeout, late=late)
    # 1 é "achou falha crítica" e 3 é "ficou incompleta": os dois têm relatório.
    if code not in (0, 1, 3) or not output.is_file():
        raise ScanFailed("a análise falhou")
    if output.stat().st_size > MAX_REPORT_BYTES:
        raise ScanFailed("o relatório ficou grande demais")
    report: dict[str, Any] = json.loads(output.read_text(encoding="utf-8"))
    return report


def scan_repository(url: str, *, timeout: float, protocol: str = "https") -> dict[str, Any]:
    """Clona em uma pasta temporária, analisa e apaga tudo."""
    with tempfile.TemporaryDirectory(prefix="pentefino-", ignore_cleanup_errors=True) as temporary:
        home = Path(temporary)
        folder = home / "codigo"
        clone(url, folder, home=home, timeout=timeout, protocol=protocol)
        return analyze(folder, home=home, timeout=timeout)
