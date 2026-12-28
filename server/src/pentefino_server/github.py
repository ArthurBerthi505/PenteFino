"""O que a plataforma usa da API do GitHub.

O login pede escopo vazio: o token só lê dados públicos, que é o necessário para listar os
repositórios públicos da pessoa e conferir que ela pode escrever neles.
"""

import re
from typing import Any
from urllib.parse import urlencode

import httpx

from pentefino_server.config import Settings

_FULL_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}")
_MAX_PAGES = 5


class GitHubError(Exception):
    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


def is_full_name(value: str) -> bool:
    """`dono/nome`, sem nada que mude o caminho de uma URL."""
    return bool(_FULL_NAME.fullmatch(value)) and value.split("/")[1] not in (".", "..")


class GitHub:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self.settings = settings
        self.transport = transport

    def authorize_url(self, state: str) -> str:
        query = urlencode(
            {
                "client_id": self.settings.github_client_id,
                "redirect_uri": f"{self.settings.base_url}/api/auth/callback",
                "scope": "",
                "state": state,
                "allow_signup": "true",
            }
        )
        return f"{self.settings.github_url}/login/oauth/authorize?{query}"

    def exchange_code(self, code: str) -> str:
        data = self._request(
            "POST",
            f"{self.settings.github_url}/login/oauth/access_token",
            json={
                "client_id": self.settings.github_client_id,
                "client_secret": self.settings.github_client_secret,
                "code": code,
                "redirect_uri": f"{self.settings.base_url}/api/auth/callback",
            },
        )
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise GitHubError("o GitHub não aceitou o login; tente de novo", 400)
        return token

    def user(self, token: str) -> dict[str, Any]:
        return self._object(self._request("GET", self._api("/user"), token=token))

    def repositories(self, token: str) -> list[dict[str, Any]]:
        """Repositórios públicos em que a pessoa pode escrever, dos mais recentes aos antigos."""
        found: list[dict[str, Any]] = []
        for page in range(1, _MAX_PAGES + 1):
            batch = self._request(
                "GET",
                self._api("/user/repos"),
                token=token,
                params={
                    "visibility": "public",
                    "affiliation": "owner,collaborator,organization_member",
                    "sort": "pushed",
                    "per_page": "100",
                    "page": str(page),
                },
            )
            if not isinstance(batch, list):
                raise GitHubError("resposta inesperada do GitHub")
            found.extend(item for item in batch if can_scan(item))
            if len(batch) < 100:
                break
        return found

    def repository(self, token: str, full_name: str) -> dict[str, Any]:
        if not is_full_name(full_name):
            raise GitHubError("nome de repositório inválido", 422)
        return self._object(self._request("GET", self._api(f"/repos/{full_name}"), token=token))

    def revoke(self, token: str) -> None:
        """Retira a autorização do aplicativo, ao excluir a conta. Falha em silêncio."""
        try:
            with self._client() as client:
                client.request(
                    "DELETE",
                    self._api(f"/applications/{self.settings.github_client_id}/grant"),
                    auth=(self.settings.github_client_id, self.settings.github_client_secret),
                    json={"access_token": token},
                )
        except httpx.HTTPError:
            pass

    def _api(self, path: str) -> str:
        return self.settings.github_api_url + path

    def _client(self) -> httpx.Client:
        return httpx.Client(
            transport=self.transport,
            timeout=15.0,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "PenteFino",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

    def _request(self, method: str, url: str, *, token: str | None = None, **options: Any) -> Any:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            with self._client() as client:
                response = client.request(method, url, headers=headers, **options)
        except httpx.HTTPError:
            raise GitHubError("não foi possível falar com o GitHub") from None
        if response.status_code == 401:
            raise GitHubError("o acesso ao GitHub expirou; entre de novo", 401)
        if response.status_code == 404:
            raise GitHubError("repositório não encontrado no GitHub", 404)
        if response.status_code in (403, 429):
            raise GitHubError("o GitHub limitou as consultas; tente mais tarde", 429)
        if response.status_code >= 400:
            raise GitHubError("o GitHub recusou a consulta")
        try:
            return response.json()
        except ValueError:
            raise GitHubError("resposta inesperada do GitHub") from None

    @staticmethod
    def _object(data: Any) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise GitHubError("resposta inesperada do GitHub")
        return data


def can_scan(repository: dict[str, Any]) -> bool:
    """Só o que a pessoa comprovadamente controla: público e com permissão de escrita."""
    permissions = repository.get("permissions") or {}
    return repository.get("private") is False and bool(
        permissions.get("admin") or permissions.get("push")
    )
