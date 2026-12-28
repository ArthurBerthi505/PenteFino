"""Configuração, toda por variáveis de ambiente. Veja `.env.example`."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
VERCEL_SCAN_TIMEOUT = 240
"""A função da Vercel dura no máximo 300 s no plano gratuito; a folga é para gravar o resultado."""


class ConfigError(RuntimeError):
    """Configuração ausente ou insegura."""


@dataclass(frozen=True, slots=True)
class Settings:
    database_url: str = "sqlite:///pentefino.db"
    redis_url: str | None = None
    """Sem Redis, as análises rodam em uma thread da própria API (só para desenvolvimento)."""
    base_url: str = "http://localhost:3000"
    """Endereço público do site. Define o retorno do login e a origem aceita."""
    encryption_key: str = ""
    """Chave Fernet que cifra os tokens do GitHub no banco."""
    github_client_id: str = ""
    github_client_secret: str = ""
    github_url: str = "https://github.com"
    github_api_url: str = "https://api.github.com"
    git_url: str = "https://github.com"
    """De onde o worker clona. Só repositórios públicos, sem credencial."""
    max_repo_mb: int = 200
    scan_timeout: int = 600
    scans_per_hour: int = 20
    explanations: bool = False
    """Explicações detalhadas pelo Claude. Precisa de credencial da API da Anthropic."""
    sentry_dsn: str | None = None
    development: bool = False
    vercel: bool = False
    """Rodando na Vercel: análise em um sandbox, sem worker nem fila."""

    @property
    def origin(self) -> str:
        parts = urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def secure_cookies(self) -> bool:
        return self.base_url.startswith("https://")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        defaults = cls()

        def text(name: str, default: str) -> str:
            return env.get(name, "").strip() or default

        def number(name: str, default: int) -> int:
            raw = text(name, str(default))
            if not raw.isdigit() or int(raw) < 1:
                raise ConfigError(f"{name} precisa ser um número maior que zero")
            return int(raw)

        def flag(name: str) -> bool:
            return text(name, "").lower() in ("1", "true", "on", "sim")

        # A própria Vercel define `VERCEL` e o endereço do projeto; o Neon, `DATABASE_URL`.
        vercel = flag("VERCEL")
        database_url = text("PENTEFINO_DATABASE_URL", "")
        base_url = text("PENTEFINO_BASE_URL", "")
        timeout = number("PENTEFINO_SCAN_TIMEOUT", defaults.scan_timeout)
        if vercel:
            database_url = database_url or text("DATABASE_URL", "")
            if not database_url or database_url.startswith("sqlite"):
                raise ConfigError("na Vercel, defina DATABASE_URL com um PostgreSQL")
            host = text("VERCEL_PROJECT_PRODUCTION_URL", "")
            base_url = base_url or (f"https://{host}" if host else "")
            timeout = min(timeout, VERCEL_SCAN_TIMEOUT)

        return cls(
            database_url=database_url or defaults.database_url,
            redis_url=text("PENTEFINO_REDIS_URL", "") or None,
            base_url=(base_url or defaults.base_url).rstrip("/"),
            encryption_key=text("PENTEFINO_ENCRYPTION_KEY", ""),
            github_client_id=text("GITHUB_CLIENT_ID", ""),
            github_client_secret=text("GITHUB_CLIENT_SECRET", ""),
            github_url=text("PENTEFINO_GITHUB_URL", defaults.github_url).rstrip("/"),
            github_api_url=text("PENTEFINO_GITHUB_API_URL", defaults.github_api_url).rstrip("/"),
            git_url=text("PENTEFINO_GIT_URL", defaults.git_url).rstrip("/"),
            max_repo_mb=number("PENTEFINO_MAX_REPO_MB", defaults.max_repo_mb),
            scan_timeout=timeout,
            scans_per_hour=number("PENTEFINO_SCANS_PER_HOUR", defaults.scans_per_hour),
            explanations=flag("PENTEFINO_EXPLANATIONS"),
            sentry_dsn=text("PENTEFINO_SENTRY_DSN", "") or None,
            development=text("PENTEFINO_ENV", "") == "development",
            vercel=vercel,
        )

    def for_api(self) -> "Settings":
        """Confere o que só a API precisa. O worker não recebe segredo nenhum."""
        settings = self
        local = urlsplit(self.base_url).hostname in _LOCAL_HOSTS
        if not self.secure_cookies and not local:
            raise ConfigError("PENTEFINO_BASE_URL precisa usar https:// fora da própria máquina")
        if not self.encryption_key:
            if not self.development:
                raise ConfigError(
                    "defina PENTEFINO_ENCRYPTION_KEY (gere com `python -m pentefino_server.keygen`)"
                )
            # Em desenvolvimento, uma chave por execução: reiniciar só pede um novo login.
            settings = replace(settings, encryption_key=Fernet.generate_key().decode())
        try:
            Fernet(settings.encryption_key)
        except ValueError:
            raise ConfigError("PENTEFINO_ENCRYPTION_KEY não é uma chave válida") from None
        if not self.github_client_id or not self.github_client_secret:
            raise ConfigError("defina GITHUB_CLIENT_ID e GITHUB_CLIENT_SECRET")
        return settings
