import time
from pathlib import Path

import pytest
from fake_secrets import FAKE
from git_helpers import commit, git

from vulnradar.core import engine
from vulnradar.core.models import Finding, Severity
from vulnradar.scanners.base import SourceFile
from vulnradar.scanners.generic import shannon_entropy
from vulnradar.scanners.secrets import SecretsScanner

SECRET = FAKE["generic_password"]
OTHER = FAKE["generic_token"]


def scan_text(text: str, path: str = "app.py") -> list[Finding]:
    return list(SecretsScanner().scan_file(SourceFile(path, text)))


@pytest.mark.parametrize(
    ("path", "template"),
    [
        ("app.py", 'DB_PASSWORD = "{}"'),
        ("app.py", "senha: str = '{}'"),
        ("app.js", 'const apiKey = "{}";'),
        ("config.json", '{{"client_secret": "{}"}}'),
        ("app.php", "'auth_token' => '{}',"),
        (".env", "SECRET_KEY={}"),
        (".env.local", "export API_TOKEN={}\r\n"),
        ("docker-compose.yml", "  - POSTGRES_PASSWORD={}"),
        ("config.yaml", "password: {}  # do banco"),
    ],
)
def test_detects_and_hides_the_whole_value(path: str, template: str) -> None:
    [finding] = scan_text(template.format(SECRET), path)

    assert (finding.rule_id, finding.severity) == ("generic-secret", Severity.HIGH)
    assert finding.snippet.endswith(" = ****")
    assert SECRET[-4:] not in str(finding.to_dict())
    assert finding.fingerprint not in str(finding.to_dict())


@pytest.mark.parametrize(
    "line",
    [
        'password = "password"',
        'password = "changeme123"',
        'password = "<sua-senha-1>"',
        'password = "${DB_PASSWORD}"',
        'token = "{token}-v1-final"',
        'password = "Senha incorreta, tente de novo!"',
        'TOKEN_URL = "oauth2/v2.0/token"',
        'token_header = "X-Auth-Token-V2"',
        'secret_file = "secrets/prod-1.json"',
        'private_key_path = "/etc/ssl/key-01"',
        'SECRET_HEADER = "X-Auth-Token"',
        'password_field = "new-password-1"',
        'username = "k9#Vq2!mZx7$"',
        "password = get_password_v2(user)",
        'password = "aaaaaaa1"',
        "_TOKEN_REF = r'[A-Z]\\w*'",
        "_token_end = r'(?=\\s|#|$)'",
    ],
)
def test_ignores_what_only_looks_like_a_secret(line: str) -> None:
    assert scan_text(line) == []


def test_unquoted_values_only_count_in_config_files() -> None:
    line = f"password = {SECRET}"

    assert scan_text(line, "app.py") == []
    assert len(scan_text(line, "settings.ini")) == 1


def test_provider_keys_are_not_reported_twice() -> None:
    [finding] = scan_text(f'STRIPE_SECRET_KEY = "{FAKE["stripe_live_key"]}"')

    assert finding.rule_id == "stripe-live-secret-key"


def test_id_does_not_depend_on_the_value() -> None:
    [first] = scan_text(f'password = "{SECRET}"')
    [second] = scan_text(f'\n\npassword = "{OTHER}"')
    [elsewhere] = scan_text(f'password = "{SECRET}"', "outro.py")

    assert first.id == second.id != elsewhere.id
    assert first.key == elsewhere.key != second.key


def test_entropy() -> None:
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcdefgh") == 3


@pytest.mark.parametrize("filler", ["password", "a.", "token = ", " "])
def test_huge_lines_do_not_hang(filler: str) -> None:
    start = time.perf_counter()

    scan_text(filler * (300_000 // len(filler)), ".env")

    assert time.perf_counter() - start < 10


@pytest.mark.usefixtures("isolated_git")
def test_history_keeps_an_old_value_of_the_same_variable(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    commit(tmp_path, {"app.py": f'password = "{SECRET}"\n'})
    commit(tmp_path, {"app.py": f'password = "{OTHER}"\n'})

    current, old = engine.scan(tmp_path).findings

    assert (current.current, old.current) == (True, False)
    assert current.id == old.id
    assert current.commit != old.commit

    (tmp_path / ".vulnradarignore").write_text(f"id:{current.id}\n")
    result = engine.scan(tmp_path)
    assert (result.findings, len(result.ignored)) == ([], 2)
