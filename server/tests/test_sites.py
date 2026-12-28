from collections.abc import Callable

import httpx
import pytest

from conftest import Platform
from pentefino.core.models import ScanResult
from pentefino.scanners import web_headers
from pentefino_server.domains import DomainError, Verifier, normalize_host


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "http://[::1]/",
        "localhost",
        "servidor",
        "db.internal",
        "nas.local",
        "exemplo.com:8080",
        "ftp://exemplo.com",
        "https://a:b@exemplo.com",
    ],
)
def test_internal_or_odd_addresses_are_refused(address: str) -> None:
    with pytest.raises(DomainError):
        normalize_host(address)


def test_the_host_is_taken_from_an_address() -> None:
    assert normalize_host("  HTTPS://Loja.COM.br/entrar?x=1 ") == "loja.com.br"
    assert normalize_host("ação.com.br") == "xn--ao-siap.com.br"


def _site_scan(sites: list[str]) -> Callable[[str], ScanResult]:
    def scan(host: str) -> ScanResult:
        sites.append(host)
        transport = httpx.MockTransport(lambda request: httpx.Response(200, headers={}))
        return web_headers.check(
            host,
            allow_private=False,
            transport=transport,
            resolver=lambda name, port: ["93.184.215.14"],
        )

    return scan


def test_a_site_is_only_checked_after_the_owner_proves_control(platform: Platform) -> None:
    scanned: list[str] = []
    platform.worker.sites = _site_scan(scanned)
    client = platform.client("ana")
    site = client.post("/api/sites", json={"address": "https://loja.com.br/"}).json()
    path = f"/api/sites/{site['id']}"
    assert site["verified"] is False
    assert site["proof"]["txt_name"] == "_pentefino.loja.com.br"
    assert client.post(f"{path}/scans").status_code == 403
    assert client.post(f"{path}/verify").status_code == 422

    platform.txt[site["proof"]["txt_name"]] = [site["proof"]["txt_value"]]
    assert client.post(f"{path}/verify").json()["verified"] is True
    started = client.post(f"{path}/scans")
    assert started.status_code == 202, started.text
    scan = client.get(f"/api/scans/{started.json()['id']}").json()
    assert scan["status"] == "done" and scanned == ["loja.com.br"]
    assert scan["kind"] == "site" and scan["grade"]
    assert "web-sem-hsts" in [f["rule_id"] for f in scan["findings"]]


def test_losing_the_proof_stops_the_check(platform: Platform) -> None:
    scanned: list[str] = []
    platform.worker.sites = _site_scan(scanned)
    client = platform.client("ana")
    site = client.post("/api/sites", json={"address": "loja.com.br"}).json()
    platform.txt[site["proof"]["txt_name"]] = [site["proof"]["txt_value"]]
    client.post(f"/api/sites/{site['id']}/verify")

    platform.txt.clear()
    scan_id = client.post(f"/api/sites/{site['id']}/scans").json()["id"]
    assert client.get(f"/api/scans/{scan_id}").json()["status"] == "failed"
    assert scanned == []
    assert client.get(f"/api/sites/{site['id']}").json()["verified"] is False


def _verifier(handler: Callable[[httpx.Request], httpx.Response], address: str) -> Verifier:
    return Verifier(
        txt=lambda name: [],
        transport=httpx.MockTransport(handler),
        resolver=lambda host, port: [address],
    )


def test_the_proof_can_be_a_file_on_the_site() -> None:
    verifier = _verifier(lambda request: httpx.Response(200, text="abc\n"), "93.184.215.14")
    assert verifier.verify("loja.com.br", "abc")
    assert not verifier.verify("loja.com.br", "outro")


def test_the_proof_file_does_not_follow_redirects_or_reach_the_inside() -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://atacante.com/prova"}, text="abc")

    assert not _verifier(redirect, "93.184.215.14").verify("loja.com.br", "abc")
    inside = _verifier(lambda request: httpx.Response(200, text="abc"), "10.0.0.5")
    assert not inside.verify("loja.com.br", "abc")
