import httpx
from sqlalchemy import select

from conftest import Platform
from pentefino_server.models import LoginSession, User


def test_health_and_security_headers(platform: Platform) -> None:
    response = platform.client().get("/api/health")
    assert response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in response.headers["content-security-policy"]


def test_login_asks_for_no_scope(platform: Platform) -> None:
    response = platform.client().get("/api/auth/login")
    target = httpx.URL(response.headers["location"])
    assert target.host == "github.com"
    assert target.params["scope"] == ""
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_callback_needs_the_state_from_this_browser(platform: Platform) -> None:
    client = platform.client()
    client.get("/api/auth/login")
    response = client.get("/api/auth/callback", params={"code": "ana", "state": "forjado"})
    assert response.headers["location"].endswith("/?erro=login")
    assert client.get("/api/me").status_code == 401


def test_callback_with_a_bad_code_does_not_log_in(platform: Platform) -> None:
    client = platform.client()
    start = client.get("/api/auth/login")
    state = httpx.URL(start.headers["location"]).params["state"]
    response = client.get("/api/auth/callback", params={"code": "nada", "state": state})
    assert response.headers["location"].endswith("/?erro=login")


def test_token_and_session_are_not_stored_in_the_clear(platform: Platform) -> None:
    client = platform.client("ana")
    assert client.get("/api/me").json()["login"] == "ana"
    with platform.sessions() as db:
        user = db.scalars(select(User)).one()
        session = db.scalars(select(LoginSession)).one()
    assert user.token and "token-ana" not in user.token
    assert session.id != client.cookies["pf_session"]


def test_logout_ends_the_session(platform: Platform) -> None:
    client = platform.client("ana")
    stolen = client.cookies["pf_session"]
    assert client.post("/api/auth/logout").status_code == 200
    other = platform.client()
    other.cookies.set("pf_session", stolen)
    assert other.get("/api/me").status_code == 401


def test_changes_need_the_custom_header_and_the_same_origin(platform: Platform) -> None:
    client = platform.client("ana")
    body = {"full_name": "ana/loja"}
    del client.headers["x-pentefino"]
    assert client.post("/api/repositories", json=body).status_code == 403
    client.headers["x-pentefino"] = "1"
    evil = {"Origin": "https://atacante.example"}
    assert client.post("/api/repositories", json=body, headers=evil).status_code == 403
    same = {"Origin": "http://localhost:3000"}
    assert client.post("/api/repositories", json=body, headers=same).status_code == 201
