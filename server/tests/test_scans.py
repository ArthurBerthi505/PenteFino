from datetime import timedelta
from typing import Any

from sqlalchemy import select

from conftest import FAKE_AWS_KEY, Platform, repository
from pentefino_server.models import FindingRow, Scan, now


def add(platform: Platform, login: str = "ana", name: str = "ana/loja") -> Any:
    client = platform.client(login)
    response = client.post("/api/repositories", json={"full_name": name})
    assert response.status_code == 201, response.text
    return client, response.json()["id"]


def test_only_public_repositories_with_write_access_are_offered(platform: Platform) -> None:
    client = platform.client("ana")
    assert client.get("/api/github/repositories").json() == [
        {"full_name": "ana/loja", "added": False}
    ]


def test_private_or_read_only_repositories_cannot_be_added(platform: Platform) -> None:
    client = platform.client("ana")
    for name, status in (("ana/segredo", 403), ("outro/projeto", 403), ("ana/nada", 404)):
        assert client.post("/api/repositories", json={"full_name": name}).status_code == status
    for name in ("../..", "ana", "ana/..", "ana/loja/extra", "a b/c"):
        assert client.post("/api/repositories", json={"full_name": name}).status_code == 422


def test_adding_twice_is_refused(platform: Platform) -> None:
    client, _ = add(platform)
    again = client.post("/api/repositories", json={"full_name": "ana/loja"})
    assert again.status_code == 409


def test_scan_stores_masked_findings_and_a_grade(platform: Platform) -> None:
    client, repository_id = add(platform)
    started = client.post(f"/api/repositories/{repository_id}/scans")
    assert started.status_code == 202, started.text

    scan = client.get(f"/api/scans/{started.json()['id']}").json()
    assert scan["status"] == "done"
    assert scan["grade"] in ("D", "F") and scan["score"] < 60
    assert scan["counts"] == {"critical": 1, "medium": 1}
    assert [f["severity"] for f in scan["findings"]] == ["critical", "medium"]
    assert scan["details"]["files_scanned"] == 2
    assert FAKE_AWS_KEY not in str(scan)
    with platform.sessions() as db:
        rows = db.scalars(select(FindingRow)).all()
    assert rows and all(FAKE_AWS_KEY not in row.snippet for row in rows)

    listed = client.get("/api/repositories").json()
    assert listed[0]["scans"][0]["grade"] == scan["grade"]


def test_exported_reports_keep_the_ids_of_the_command_line(
    platform: Platform, report: dict[str, Any]
) -> None:
    client, repository_id = add(platform)
    scan_id = client.post(f"/api/repositories/{repository_id}/scans").json()["id"]

    page = client.get(f"/api/scans/{scan_id}/export")
    assert page.headers["content-disposition"].endswith(f'"pentefino-{scan_id}.html"')
    assert "style-src" in page.headers["content-security-policy"]
    assert all(f"id:{f['id']}" in page.text for f in report["findings"])
    assert "Nota" in page.text and FAKE_AWS_KEY not in page.text

    markdown = client.get(f"/api/scans/{scan_id}/export", params={"format": "markdown"})
    assert "## PenteFino" in markdown.text


def test_permission_is_checked_again_before_each_scan(platform: Platform) -> None:
    client, repository_id = add(platform)
    path = f"/api/repositories/{repository_id}/scans"

    platform.github.repositories["ana"][0] = repository(1, "ana/loja", private=True)
    assert client.post(path).status_code == 403
    platform.github.repositories["ana"][0] = repository(9, "ana/loja")
    assert client.post(path).status_code == 409
    platform.github.repositories["ana"][0] = repository(1, "ana/loja", size=999_999)
    assert client.post(path).status_code == 413


def test_one_scan_at_a_time_per_target_and_a_limit_per_hour(platform: Platform) -> None:
    platform.queue.immediate = False
    client, repository_id = add(platform)
    path = f"/api/repositories/{repository_id}/scans"
    first = client.post(path)
    assert first.json()["status"] == "queued"
    assert client.post(path).status_code == 409

    platform.worker.run(first.json()["id"])
    object.__setattr__(platform.app.state.services.settings, "scans_per_hour", 1)
    assert client.post(path).status_code == 429


def test_a_scan_that_never_finished_is_marked_as_failed(platform: Platform) -> None:
    platform.queue.immediate = False
    client, repository_id = add(platform)
    path = f"/api/repositories/{repository_id}/scans"
    scan_id = client.post(path).json()["id"]
    with platform.sessions() as db:
        db.get_one(Scan, scan_id).created_at = now() - timedelta(hours=3)
        db.commit()
    assert client.get(f"/api/scans/{scan_id}").json()["status"] == "failed"
    assert client.post(path).status_code == 202


def test_the_worker_reports_why_it_failed_without_internal_details(platform: Platform) -> None:
    def broken(name: str) -> dict[str, Any]:
        raise RuntimeError("senha do banco: hunter2")

    platform.worker.repositories = broken
    client, repository_id = add(platform)
    scan_id = client.post(f"/api/repositories/{repository_id}/scans").json()["id"]
    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "failed"
    assert scan["error"] == "erro interno; tente de novo"
    assert client.get(f"/api/scans/{scan_id}/export").status_code == 409


def test_a_scan_runs_only_once(platform: Platform) -> None:
    client, repository_id = add(platform)
    scan_id = client.post(f"/api/repositories/{repository_id}/scans").json()["id"]
    platform.worker.run(scan_id)
    assert len(client.get(f"/api/scans/{scan_id}").json()["findings"]) == 2


def test_removing_a_repository_removes_its_reports(platform: Platform) -> None:
    client, repository_id = add(platform)
    scan_id = client.post(f"/api/repositories/{repository_id}/scans").json()["id"]
    assert client.delete(f"/api/repositories/{repository_id}").status_code == 204
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    with platform.sessions() as db:
        assert db.scalars(select(FindingRow)).all() == []
