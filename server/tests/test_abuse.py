"""O que um usuário autenticado pode tentar para esgotar a plataforma."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from conftest import Platform
from pentefino.core.models import ScanResult
from pentefino.scanners import web_headers
from pentefino_server import explain, worker
from pentefino_server.limits import Gate


def add_repository(platform: Platform) -> tuple[TestClient, str]:
    client = platform.client("ana")
    created = client.post("/api/repositories", json={"full_name": "ana/loja"}).json()
    return client, f"/api/repositories/{created['id']}"


def test_simultaneous_requests_cannot_pass_the_scan_limit(platform: Platform) -> None:
    platform.queue.immediate = False
    client, path = add_repository(platform)

    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(lambda _: client.post(f"{path}/scans").status_code, range(8)))

    assert sorted(codes) == [202] + [409] * 7
    assert len(platform.queue.waiting) == 1


def test_removing_a_target_does_not_reset_the_hourly_limit(platform: Platform) -> None:
    object.__setattr__(platform.app.state.services.settings, "scans_per_hour", 1)
    client, path = add_repository(platform)
    assert client.post(f"{path}/scans").status_code == 202
    assert client.delete(path).status_code == 204

    client, path = add_repository(platform)

    assert client.post(f"{path}/scans").status_code == 429
    assert len(client.get("/api/me/export").json()["analysis_requests"]) == 1


def test_each_person_has_one_domain_check_at_a_time(platform: Platform) -> None:
    client = platform.client("ana")
    site = client.post("/api/sites", json={"address": "exemplo.com.br"}).json()
    user_id = 1

    with platform.app.state.services.verifications.enter(user_id):
        busy = client.post(f"/api/sites/{site['id']}/verify")

    assert busy.status_code == 429
    assert client.post(f"/api/sites/{site['id']}/verify").status_code == 422


def test_the_gate_limits_keys_and_the_total() -> None:
    gate = Gate(2)
    with gate.enter("a") as first, gate.enter("a") as repeated:
        assert first and not repeated
        with gate.enter("b") as second, gate.enter("c") as third:
            assert second and not third
    with gate.enter("c") as after:
        assert after


def test_explanations_are_limited_per_person_and_pause_after_a_failure() -> None:
    moment = [1000.0]
    explainer = explain.Explainer(clock=lambda: moment[0])

    with pytest.raises(explain.ExplanationUnavailable), explainer.allow("regra", 1):
        raise explain.ExplanationUnavailable("falhou")
    again = pytest.raises(explain.ExplanationUnavailable, match="mais tarde")
    with again, explainer.allow("regra", 2):
        pass
    moment[0] += explain.FAILURE_PAUSE + 1
    busy = pytest.raises(explain.ExplanationUnavailable, match="instantes")
    with explainer.allow("regra", 2), busy, explainer.allow("regra", 3):
        pass

    for number in range(explain.REQUESTS_PER_HOUR):
        with explainer.allow(f"outra-{number}", 9):
            pass
    over = pytest.raises(explain.ExplanationUnavailable, match="muitas")
    with over, explainer.allow("mais-uma", 9):
        pass


def test_the_platform_only_checks_the_verified_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: dict[str, object] = {}

    def check(host: str, **options: object) -> ScanResult:
        asked.update(options, host=host)
        return ScanResult()

    monkeypatch.setattr(web_headers, "check", check)

    worker._check_site("exemplo.com.br")

    assert asked == {"host": "exemplo.com.br", "allow_private": False, "within": "exemplo.com.br"}
