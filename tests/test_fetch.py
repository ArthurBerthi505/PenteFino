"""O que um servidor hostil pode tentar contra as requisições da plataforma."""

import gzip
import socket
import threading
import time

import httpx
import pytest

from pentefino.core import fetch
from pentefino.scanners import web_headers

PUBLIC = "93.184.215.14"


def public(host: str, port: int) -> list[str]:
    return [PUBLIC]


class Drip:
    """Um servidor local que manda o começo da resposta e depois um byte de cada vez."""

    def __init__(self, start: bytes) -> None:
        self.disconnected = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._listener.getsockname()[1]}/"
        self._thread = threading.Thread(target=self._serve, args=(start,))
        self._thread.start()

    def _serve(self, start: bytes) -> None:
        connection, _ = self._listener.accept()
        with connection:
            connection.recv(65536)
            connection.sendall(start)
            # Cada byte chega bem antes do limite por leitura. Só quem lê pode desistir.
            for _ in range(100):
                time.sleep(0.1)
                try:
                    connection.sendall(b"x")
                except OSError:
                    self.disconnected.set()
                    return

    def close(self) -> None:
        self._thread.join(15)
        self._listener.close()


@pytest.mark.parametrize(
    ("start", "max_body"),
    [
        (b"HTTP/1.1 200 OK\r\n", 0),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n", 1024),
    ],
    ids=["cabeçalhos", "corpo"],
)
def test_a_dripping_server_hits_the_total_deadline(start: bytes, max_body: int) -> None:
    server = Drip(start)
    fetch._ssl_context()  # fora do prazo, como em `fetch`
    started = time.monotonic()
    try:
        with pytest.raises(fetch.FetchError) as raised:
            fetch.fetch(
                server.url,
                allow_private=True,
                max_body=max_body,
                transport=fetch._DeadlineTransport(started + 2),
            )
        elapsed = time.monotonic() - started
        assert server.disconnected.wait(5), "a conexão não foi encerrada"
    finally:
        server.close()

    assert raised.value.kind == "connect"
    assert 1.9 < elapsed < 8


def test_the_platform_mode_always_has_a_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    used: list[float] = []

    def spy(deadline: float) -> httpx.BaseTransport:
        used.append(deadline)
        return httpx.MockTransport(lambda request: httpx.Response(200))

    monkeypatch.setattr(fetch, "_DeadlineTransport", spy)
    # O transporte dos testes, que barra a rede, sai do caminho: aqui vale o de produção.
    monkeypatch.setattr(fetch, "default_transport", lambda: None)

    fetch.fetch("https://exemplo.com.br", allow_private=False, resolver=public)

    assert len(used) == 1


def test_a_compressed_body_is_never_expanded() -> None:
    bomb = gzip.compress(gzip.compress(b"0" * 5_000_000))
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["accept-encoding"])
        headers = {"Content-Encoding": "gzip, gzip"}
        return httpx.Response(200, headers=headers, stream=httpx.ByteStream(bomb))

    response = fetch.fetch(
        "https://exemplo.com.br",
        allow_private=False,
        max_body=1024,
        transport=httpx.MockTransport(answer),
        resolver=public,
    )

    assert seen == ["identity"]
    assert response.body == bomb[:1024]


def test_nat64_addresses_are_judged_by_the_ipv4_they_reach() -> None:
    assert not fetch.is_public("64:ff9b::7f00:1")
    assert not fetch.is_public("64:ff9b::a00:1")
    assert fetch.is_public("64:ff9b::5db8:d70e")


def redirecting(target: str, asked: list[str]) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        asked.append(host)
        if host == "exemplo.com.br" and request.url.scheme == "https":
            return httpx.Response(302, headers={"Location": target})
        return httpx.Response(200, headers={"Content-Type": "text/html"})

    return httpx.MockTransport(answer)


@pytest.mark.parametrize(
    "target", ["https://terceiro.com.br/", "https://exemplo.com.br.terceiro.com/"]
)
def test_a_redirect_cannot_take_the_check_to_another_domain(target: str) -> None:
    asked: list[str] = []

    result = web_headers.check(
        "exemplo.com.br",
        allow_private=False,
        within="exemplo.com.br",
        transport=redirecting(target, asked),
        resolver=public,
    )

    assert set(asked) == {"exemplo.com.br"}
    assert result.url == "https://exemplo.com.br"
    assert result.incomplete
    assert "fora do domínio verificado" in result.warnings[0]
    assert "web-sem-csp" not in {finding.rule_id for finding in result.findings}


def test_a_redirect_to_a_subdomain_is_followed() -> None:
    asked: list[str] = []

    result = web_headers.check(
        "exemplo.com.br",
        allow_private=False,
        within="exemplo.com.br",
        transport=redirecting("https://www.exemplo.com.br/", asked),
        resolver=public,
    )

    assert result.url == "https://www.exemplo.com.br"
    assert not result.incomplete
