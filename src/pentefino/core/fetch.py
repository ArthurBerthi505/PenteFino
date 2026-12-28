"""Requisições a endereços informados por alguém.

Com `allow_private=False` (a plataforma web), o nome é resolvido antes, só endereços públicos são
aceitos e a conexão vai para o IP já conferido. Assim um domínio não consegue apontar o servidor
para a própria rede interna, nem trocar de IP entre a conferência e a conexão (SSRF).
"""

import ipaddress
import socket
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass

import httpx

from pentefino import __version__

USER_AGENT = f"PenteFino/{__version__} (verificacao passiva)"
TIMEOUT = 10.0
MAX_REDIRECTS = 5
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS = {"http": 80, "https": 443}

Resolver = Callable[[str, int], list[str]]


class FetchError(Exception):
    """A requisição não pôde ser feita. `kind`: `url`, `dns`, `blocked`, `tls` ou `connect`."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class Response:
    url: str
    status: int
    headers: httpx.Headers
    body: bytes = b""


def default_transport() -> httpx.BaseTransport | None:
    """Trocado nos testes."""
    return None


def resolve(host: str, port: int) -> list[str]:
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise FetchError("dns", f"o endereço {host} não foi encontrado") from None
    return [str(entry[4][0]) for entry in found]


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def parse_url(url: str) -> httpx.URL:
    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL:
        raise FetchError("url", "endereço inválido") from None
    if parsed.scheme not in _DEFAULT_PORTS or not parsed.host:
        raise FetchError("url", "use um endereço http:// ou https://")
    if parsed.userinfo:
        raise FetchError("url", "não coloque usuário e senha no endereço")
    return parsed


def _is_tls(error: BaseException | None) -> bool:
    while error is not None:
        if isinstance(error, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in str(error):
            return True
        error = error.__cause__ or error.__context__
    return False


def _send(
    client: httpx.Client,
    url: httpx.URL,
    headers: Mapping[str, str],
    *,
    allow_private: bool,
    resolver: Resolver,
    max_body: int,
) -> Response:
    sent = dict(headers)
    target = url
    extensions: dict[str, str] = {}
    if not allow_private:
        port = url.port or _DEFAULT_PORTS[url.scheme]
        if port not in _DEFAULT_PORTS.values():
            raise FetchError("blocked", "só as portas 80 e 443 são aceitas")
        addresses = resolver(url.host, port)
        if not addresses or not all(is_public(address) for address in addresses):
            raise FetchError("blocked", f"{url.host} aponta para uma rede interna ou reservada")
        sent["Host"] = url.netloc.decode("ascii")
        extensions["sni_hostname"] = url.raw_host.decode("ascii")
        target = url.copy_with(host=addresses[0])

    try:
        with client.stream("GET", target, headers=sent, extensions=extensions) as response:
            body = b""
            if max_body:
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) >= max_body:
                        break
            return Response(str(url), response.status_code, response.headers, body[:max_body])
    except httpx.HTTPError as error:
        if _is_tls(error):
            raise FetchError("tls", f"o certificado de {url.host} não é válido") from None
        raise FetchError("connect", f"não foi possível conectar a {url.host}") from None


def fetch(
    url: str,
    *,
    allow_private: bool,
    headers: Mapping[str, str] | None = None,
    follow: bool = True,
    max_body: int = 0,
    transport: httpx.BaseTransport | None = None,
    resolver: Resolver = resolve,
) -> Response:
    """GET em `url`, seguindo redirecionamentos com a mesma conferência a cada salto."""
    current = parse_url(url)
    sent = {"User-Agent": USER_AGENT, **(headers or {})}
    with httpx.Client(
        transport=transport or default_transport(),
        timeout=TIMEOUT,
        # Um proxy do ambiente resolveria o nome de novo e anularia a conferência.
        trust_env=allow_private,
    ) as client:
        for _ in range(MAX_REDIRECTS + 1):
            response = _send(
                client,
                current,
                sent,
                allow_private=allow_private,
                resolver=resolver,
                max_body=max_body,
            )
            location = response.headers.get("location")
            if not follow or response.status not in _REDIRECTS or not location:
                return response
            try:
                joined = current.join(location)
            except httpx.InvalidURL:
                return response
            current = parse_url(str(joined))
    raise FetchError("connect", "redirecionamentos demais")
