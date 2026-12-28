"""Requisições a endereços informados por alguém.

Com `allow_private=False` (a plataforma web), o nome é resolvido antes, só endereços públicos são
aceitos e a conexão vai para o IP já conferido. Assim um domínio não consegue apontar o servidor
para a própria rede interna, nem trocar de IP entre a conferência e a conexão (SSRF).

Quem responde pode ser hostil: o corpo nunca é descomprimido (alguns bytes virariam centenas de
megabytes) e há um prazo para a requisição inteira, não só para cada leitura, senão um servidor que
manda um byte por vez a segura por horas.
"""

import ipaddress
import socket
import ssl
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from typing import Any, cast

import httpcore
import httpx

from pentefino import __version__

USER_AGENT = f"PenteFino/{__version__} (verificacao passiva)"
TIMEOUT = 10.0
TOTAL_TIMEOUT = 20.0
MAX_REDIRECTS = 5
REDIRECTS = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_NAT64 = ipaddress.ip_network("64:ff9b::/96")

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
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            # Em redes NAT64, os últimos 32 bits são o IPv4 que será de fato alcançado.
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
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


def _left(deadline: float, timeout: float | None, error: type[Exception]) -> float:
    """O tempo para a próxima operação de rede, sem passar do prazo total."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise error("prazo esgotado")
    return left if timeout is None else min(timeout, left)


class _DeadlineStream(httpcore.NetworkStream):
    def __init__(self, stream: httpcore.NetworkStream, deadline: float) -> None:
        self._stream = stream
        self._deadline = deadline

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        left = _left(self._deadline, timeout, httpcore.ReadTimeout)
        return self._stream.read(max_bytes, left)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._stream.write(buffer, _left(self._deadline, timeout, httpcore.WriteTimeout))

    def close(self) -> None:
        self._stream.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        left = _left(self._deadline, timeout, httpcore.ConnectTimeout)
        secure = self._stream.start_tls(ssl_context, server_hostname, left)
        return _DeadlineStream(secure, self._deadline)

    def get_extra_info(self, info: str) -> Any:
        return self._stream.get_extra_info(info)


class _DeadlineBackend(httpcore.NetworkBackend):
    def __init__(self, deadline: float) -> None:
        self._backend = httpcore.SyncBackend()
        self._deadline = deadline

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        left = _left(self._deadline, timeout, httpcore.ConnectTimeout)
        stream = self._backend.connect_tcp(host, port, left, local_address, socket_options)
        return _DeadlineStream(stream, self._deadline)


@cache
def _ssl_context() -> ssl.SSLContext:
    """Carregar os certificados é lento: uma vez por processo, fora do prazo de cada pedido."""
    return httpx.create_ssl_context(trust_env=False)


class _DeadlineTransport(httpx.HTTPTransport):
    """O transporte do httpx, com um prazo que vale para a requisição inteira."""

    def __init__(self, deadline: float) -> None:
        context = _ssl_context()
        super().__init__(verify=context, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=context,
            network_backend=_DeadlineBackend(deadline),
        )


def _send(
    client: httpx.Client,
    url: httpx.URL,
    headers: Mapping[str, str],
    *,
    allow_private: bool,
    resolver: Resolver,
    max_body: int,
    deadline: float,
) -> Response:
    # Sem compressão: o que chega é o que ocupa memória.
    sent = {**headers, "Accept-Encoding": "identity"}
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
                # O fluxo cru: `iter_bytes` descomprimiria o que o servidor mandasse.
                for chunk in cast(httpx.SyncByteStream, response.stream):
                    body += chunk
                    if len(body) >= max_body or time.monotonic() > deadline:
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
    may_follow: Callable[[httpx.URL], bool] | None = None,
    total_timeout: float = TOTAL_TIMEOUT,
    transport: httpx.BaseTransport | None = None,
    resolver: Resolver = resolve,
) -> Response:
    """GET em `url`, seguindo redirecionamentos com a mesma conferência a cada salto.

    Um redirecionamento que `may_follow` recusa não é seguido: a resposta 3xx é devolvida.
    """
    current = parse_url(url)
    sent = {"User-Agent": USER_AGENT, **(headers or {})}
    transport = transport or default_transport()
    if transport is None and not allow_private:
        _ssl_context()
    deadline = time.monotonic() + total_timeout
    # Na máquina de quem usa a CLI, o proxy do ambiente precisa continuar valendo.
    if transport is None and not allow_private:
        transport = _DeadlineTransport(deadline)
    with httpx.Client(
        transport=transport,
        timeout=TIMEOUT,
        # Um proxy do ambiente resolveria o nome de novo e anularia a conferência.
        trust_env=allow_private,
    ) as client:
        for _ in range(MAX_REDIRECTS + 1):
            if time.monotonic() > deadline:
                raise FetchError("connect", f"{current.host} demorou demais para responder")
            response = _send(
                client,
                current,
                sent,
                allow_private=allow_private,
                resolver=resolver,
                max_body=max_body,
                deadline=deadline,
            )
            location = response.headers.get("location")
            if not follow or response.status not in REDIRECTS or not location:
                return response
            try:
                joined = current.join(location)
            except httpx.InvalidURL:
                return response
            following = parse_url(str(joined))
            if may_follow is not None and not may_follow(following):
                return response
            current = following
    raise FetchError("connect", "redirecionamentos demais")
