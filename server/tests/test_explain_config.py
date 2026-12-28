from dataclasses import dataclass, replace
from typing import Any

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext

from conftest import Platform
from pentefino_server.config import ConfigError, Settings
from pentefino_server.db import make_engine, normalize_url
from pentefino_server.explain import FAILURE_PAUSE, MODEL, catalog
from pentefino_server.models import Base


@dataclass
class Block:
    text: str
    type: str = "text"


@dataclass
class Message:
    content: list[Block]
    stop_reason: str = "end_turn"
    model: str = MODEL


class FakeClaude:
    def __init__(self, *answers: Message) -> None:
        self.answers = list(answers)
        self.requests: list[dict[str, Any]] = []
        self.beta = self
        self.messages = self

    def create(self, **request: Any) -> Message:
        self.requests.append(request)
        return self.answers.pop(0)


def enable(platform: Platform, fake: FakeClaude) -> None:
    services = platform.app.state.services
    services.settings = replace(services.settings, explanations=True)
    services.explainer.client = fake


def test_explanations_are_off_by_default(platform: Platform) -> None:
    client = platform.client("ana")
    assert client.get("/api/me").json()["explanations"] is False
    assert client.post("/api/rules/python-pickle/explanation").status_code == 404


def test_an_explanation_is_generated_once_and_sends_only_the_rule(platform: Platform) -> None:
    fake = FakeClaude(Message([Block("", "thinking"), Block("Porque sim.")]))
    enable(platform, fake)
    client = platform.client("ana")
    for _ in range(2):
        response = client.post("/api/rules/aws-access-key-id/explanation")
        assert response.json()["text"] == "Porque sim."
    (request,) = fake.requests
    assert request["model"] == MODEL and request["fallbacks"] == "default"
    sent = request["messages"][0]["content"]
    assert catalog()["aws-access-key-id"].explanation in sent and "ana" not in sent.split()


def test_refused_or_cut_answers_are_not_kept(platform: Platform) -> None:
    fake = FakeClaude(
        Message([], "refusal"), Message([Block("pela met")], "max_tokens"), Message([Block("ok")])
    )
    enable(platform, fake)
    client = platform.client("ana")
    path = "/api/rules/generic-secret/explanation"
    moment = [0.0]
    platform.app.state.services.explainer.clock = lambda: moment[0]
    codes = []
    for _ in range(3):
        codes.append(client.post(path).status_code)
        moment[0] += FAILURE_PAUSE + 1
    assert codes == [503, 503, 200]


def test_unknown_rules_cost_nothing(platform: Platform) -> None:
    fake = FakeClaude()
    enable(platform, fake)
    assert platform.client("ana").post("/api/rules/nada/explanation").status_code == 404
    assert fake.requests == []


def test_missing_credentials_become_a_friendly_message(
    platform: Platform, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", str(tmp_path / "vazio"))
    services = platform.app.state.services
    services.settings = replace(services.settings, explanations=True)
    response = platform.client("ana").post("/api/rules/generic-secret/explanation")
    assert response.status_code == 503
    assert "disponíveis" in response.json()["detail"]


def test_every_builtin_rule_has_a_text_to_explain() -> None:
    assert len(catalog()) > 50


def test_the_api_refuses_an_unsafe_configuration() -> None:
    complete = Settings(
        github_client_id="id", github_client_secret="x", encryption_key="a" * 43 + "="
    )
    complete.for_api()
    for broken in (
        replace(complete, base_url="http://pentefino.com.br"),
        replace(complete, encryption_key=""),
        replace(complete, encryption_key="curta"),
        replace(complete, github_client_secret=""),
    ):
        with pytest.raises(ConfigError):
            broken.for_api()
    assert replace(complete, encryption_key="", development=True).for_api().encryption_key


def test_settings_come_from_the_environment() -> None:
    settings = Settings.from_env(
        {
            "PENTEFINO_BASE_URL": "https://pf.example.com/",
            "PENTEFINO_EXPLANATIONS": "true",
            "PENTEFINO_MAX_REPO_MB": "50",
        }
    )
    assert settings.base_url == "https://pf.example.com" and settings.secure_cookies
    assert settings.explanations and settings.max_repo_mb == 50 and settings.redis_url is None
    with pytest.raises(ConfigError):
        Settings.from_env({"PENTEFINO_SCAN_TIMEOUT": "-1"})


def test_provider_database_urls_use_psycopg() -> None:
    assert normalize_url("postgres://a@b/c") == "postgresql+psycopg://a@b/c"
    assert normalize_url("sqlite:///x.db") == "sqlite:///x.db"


def test_the_migration_creates_what_the_models_describe(platform: Platform) -> None:
    engine = make_engine(platform.settings.database_url)
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    engine.dispose()
