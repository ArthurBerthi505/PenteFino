"""Um usuário nunca vê nem altera o que é de outro."""

from sqlalchemy import func, select

from conftest import Platform
from pentefino_server.models import (
    FindingRow,
    LoginSession,
    Repository,
    Scan,
    Site,
    User,
)


def test_another_user_gets_not_found_everywhere(platform: Platform) -> None:
    ana = platform.client("ana")
    repository_id = ana.post("/api/repositories", json={"full_name": "ana/loja"}).json()["id"]
    scan_id = ana.post(f"/api/repositories/{repository_id}/scans").json()["id"]
    site_id = ana.post("/api/sites", json={"address": "loja.com.br"}).json()["id"]

    bia = platform.client("bia")
    attempts = [
        bia.get(f"/api/repositories/{repository_id}"),
        bia.delete(f"/api/repositories/{repository_id}"),
        bia.post(f"/api/repositories/{repository_id}/scans"),
        bia.get(f"/api/sites/{site_id}"),
        bia.delete(f"/api/sites/{site_id}"),
        bia.post(f"/api/sites/{site_id}/verify"),
        bia.post(f"/api/sites/{site_id}/scans"),
        bia.get(f"/api/scans/{scan_id}"),
        bia.get(f"/api/scans/{scan_id}/export"),
    ]
    assert [response.status_code for response in attempts] == [404] * len(attempts)
    assert bia.get("/api/repositories").json() == []
    assert bia.get("/api/sites").json() == []
    assert bia.get("/api/me/export").json()["scans"] == []
    assert ana.get(f"/api/scans/{scan_id}").status_code == 200


def test_export_has_the_data_but_not_the_token(platform: Platform) -> None:
    ana = platform.client("ana")
    repository_id = ana.post("/api/repositories", json={"full_name": "ana/loja"}).json()["id"]
    ana.post(f"/api/repositories/{repository_id}/scans")
    response = ana.get("/api/me/export")
    data = response.json()
    assert data["account"]["login"] == "ana"
    assert data["scans"][0]["findings"]
    assert "token" not in response.text


def test_deleting_the_account_leaves_nothing_and_revokes_the_access(platform: Platform) -> None:
    ana = platform.client("ana")
    repository_id = ana.post("/api/repositories", json={"full_name": "ana/loja"}).json()["id"]
    ana.post(f"/api/repositories/{repository_id}/scans")
    ana.post("/api/sites", json={"address": "loja.com.br"})

    assert ana.delete("/api/me").status_code == 200
    assert platform.github.revoked == ["token-ana"]
    with platform.sessions() as db:
        for model in (User, LoginSession, Repository, Site, Scan, FindingRow):
            assert db.scalar(select(func.count()).select_from(model)) == 0, model.__name__
