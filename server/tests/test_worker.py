"""Clone e análise de verdade, sobre um repositório Git local."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import FAKE_AWS_KEY
from pentefino_server import clone, sandbox
from pentefino_server.queue import ThreadQueue


def git(folder: Path, *arguments: str) -> None:
    identity = ["-c", "user.name=teste", "-c", "user.email=teste@localhost"]
    subprocess.run(
        ["git", *identity, "-c", "commit.gpgsign=false", "-C", str(folder), *arguments],
        check=True,
        capture_output=True,
        env=os.environ | {"GIT_CONFIG_GLOBAL": os.devnull},
    )


@pytest.fixture
def origin(tmp_path: Path) -> Path:
    """Uma chave que foi commitada e depois apagada, e um `.py` que não pode ser importado."""
    folder = tmp_path / "origem"
    folder.mkdir()
    git(folder, "init", "--quiet")
    (folder / "config.py").write_text(f'AWS = "{FAKE_AWS_KEY}"\n', encoding="utf-8")
    (folder / "pentefino.py").write_text("raise SystemExit(77)\n", encoding="utf-8")
    git(folder, "add", ".")
    git(folder, "commit", "--quiet", "-m", "chave")
    (folder / "config.py").write_text("AWS = None\n", encoding="utf-8")
    git(folder, "commit", "--quiet", "-am", "remove a chave")
    return folder


def test_clones_analyzes_history_and_cleans_up(
    origin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "trabalho"
    workspace.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(workspace))

    report = clone.scan_repository(origin.as_uri(), timeout=120, protocol="file")

    assert report["commits_scanned"] == 2
    (finding,) = [f for f in report["findings"] if f["rule_id"] == "aws-access-key-id"]
    assert finding["current"] is False and FAKE_AWS_KEY not in str(report)
    assert list(workspace.iterdir()) == []


def test_only_https_is_cloned_by_default(origin: Path) -> None:
    with pytest.raises(clone.ScanFailed, match="clonar"):
        clone.scan_repository(origin.as_uri(), timeout=60)


def test_the_analysis_does_not_receive_the_worker_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PENTEFINO_DATABASE_URL", "postgresql://usuario:senha@banco/x")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "segredo")
    environment = clone.clean_environment(tmp_path)
    assert not any(name.startswith(("PENTEFINO", "GITHUB")) for name in environment)
    assert environment["HOME"] == str(tmp_path)


def test_a_process_that_takes_too_long_is_stopped(tmp_path: Path) -> None:
    with pytest.raises(clone.ScanFailed, match="demorou"):
        clone._run(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            cwd=tmp_path,
            env=clone.clean_environment(tmp_path),
            timeout=1,
            late="demorou",
        )


def test_the_resource_limits_can_be_applied_in_a_child() -> None:
    code = f"from {sandbox.__name__} import limit_resources; limit_resources()"
    subprocess.run([sys.executable, "-c", code], check=True)


def test_without_redis_scans_run_in_a_thread() -> None:
    done: list[int] = []
    queue = ThreadQueue(done.append)
    queue.enqueue(7)
    queue.pool.shutdown(wait=True)
    assert done == [7]
