"""Prova de que quem pede a verificação de um site controla o domínio."""

import ipaddress
from collections.abc import Callable

import dns.exception
import dns.resolver
import httpx

from pentefino.core import fetch

TXT_PREFIX = "_pentefino"
FILE_PATH = "/.well-known/pentefino-verify.txt"
_RESERVED = (".local", ".localhost", ".internal", ".test", ".invalid", ".example", ".home.arpa")

TxtResolver = Callable[[str], list[str]]


class DomainError(ValueError):
    """Endereço que não pode ser cadastrado."""


def txt_name(host: str) -> str:
    return f"{TXT_PREFIX}.{host}"


def proof(token: str) -> str:
    return f"pentefino-verify={token}"


def normalize_host(address: str) -> str:
    """Só o nome do domínio, a partir de `exemplo.com` ou de uma URL."""
    address = address.strip()
    if "://" not in address:
        address = f"https://{address}"
    try:
        url = fetch.parse_url(address)
    except fetch.FetchError as error:
        raise DomainError(str(error)) from None
    host = url.raw_host.decode("ascii").lower().rstrip(".")
    if url.port is not None:
        raise DomainError("informe o domínio sem a porta")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise DomainError("informe um domínio, não um endereço IP")
    labels = host.split(".")
    if len(labels) < 2 or len(host) > 253 or host.endswith(_RESERVED):
        raise DomainError("informe um domínio público, como exemplo.com.br")
    if not all(label and len(label) <= 63 for label in labels):
        raise DomainError("domínio inválido")
    return host


def resolve_txt(name: str) -> list[str]:
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=5.0)
    except dns.exception.DNSException:
        return []
    return [b"".join(record.strings).decode("utf-8", errors="replace") for record in answer]


class Verifier:
    def __init__(
        self,
        txt: TxtResolver = resolve_txt,
        transport: httpx.BaseTransport | None = None,
        resolver: fetch.Resolver = fetch.resolve,
    ) -> None:
        self.txt = txt
        self.transport = transport
        self.resolver = resolver

    def verify(self, host: str, token: str) -> bool:
        """Vale o registro TXT ou o arquivo no próprio site."""
        expected = proof(token)
        if any(value.strip() == expected for value in self.txt(txt_name(host))):
            return True
        try:
            response = fetch.fetch(
                f"https://{host}{FILE_PATH}",
                allow_private=False,
                # Sem seguir redirecionamento: a prova precisa estar no próprio domínio.
                follow=False,
                max_body=1024,
                transport=self.transport,
                resolver=self.resolver,
            )
        except fetch.FetchError:
            return False
        content = response.body.decode("utf-8", errors="replace").strip()
        return response.status == 200 and content in (expected, token)
