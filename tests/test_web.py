"""Verificação de sites, sem nenhuma requisição de verdade."""

from collections.abc import Callable

import httpx
import pytest

from pentefino.core import fetch
from pentefino.core.models import Severity
from pentefino.scanners import web_headers

SECURE_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
    "Server": "nginx",
}

Handler = Callable[[httpx.Request], httpx.Response]


def site(
    headers: dict[str, str] | list[tuple[str, str]], *, redirect_http: bool = True
) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http" and redirect_http:
            return httpx.Response(301, headers={"Location": f"https://{request.url.host}/"})
        return httpx.Response(200, headers=headers)

    return httpx.MockTransport(handle)


def public(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def rule_ids(transport: httpx.BaseTransport, address: str = "exemplo.com") -> set[str]:
    return {f.rule_id for f in web_headers.check(address, transport=transport).findings}


def test_well_configured_site_has_no_findings() -> None:
    result = web_headers.check("exemplo.com", transport=site(SECURE_HEADERS))

    assert result.findings == []
    assert result.url == "https://exemplo.com"
    assert not result.incomplete


def test_bare_site_lists_every_missing_protection() -> None:
    found = rule_ids(site({"Content-Type": "text/html"}, redirect_http=False))

    assert found == {
        "web-http-sem-redirecionamento",
        "web-sem-hsts",
        "web-sem-csp",
        "web-clickjacking",
        "web-sem-nosniff",
        "web-sem-referrer-policy",
        "web-sem-permissions-policy",
    }


def test_json_api_does_not_need_page_headers() -> None:
    found = rule_ids(site({"Content-Type": "application/json"}))

    assert found == {"web-sem-hsts", "web-sem-nosniff"}


@pytest.mark.parametrize(
    ("policy", "weak"),
    [
        ("default-src 'self'", False),
        ("script-src 'self' 'unsafe-inline'", True),
        ("script-src 'unsafe-inline' 'nonce-abc'", False),
        ("script-src 'self' 'unsafe-eval'", True),
        ("script-src *", True),
        ("script-src 'strict-dynamic' 'nonce-a' https:", False),
        ("img-src 'self'", True),
    ],
)
def test_content_security_policy_strength(policy: str, weak: bool) -> None:
    headers = {**SECURE_HEADERS, "Content-Security-Policy": policy, "X-Frame-Options": "DENY"}

    assert ("web-csp-fraca" in rule_ids(site(headers))) is weak


def test_short_hsts_and_version_disclosure() -> None:
    headers = {
        **SECURE_HEADERS,
        "Strict-Transport-Security": "max-age=300",
        "Server": "Apache/2.4.41",
        "X-Powered-By": "PHP/7.4.3",
    }

    result = web_headers.check("exemplo.com", transport=site(headers))

    assert sorted(f.rule_id for f in result.findings) == [
        "web-hsts-curto",
        "web-versao-exposta",
        "web-versao-exposta",
    ]
    assert len({f.id for f in result.findings}) == 3


def test_cookie_problems_never_show_the_value() -> None:
    headers = [*SECURE_HEADERS.items(), ("Set-Cookie", "sessionid=segredo123; Path=/")]

    result = web_headers.check("exemplo.com", transport=site(headers))

    assert {f.rule_id for f in result.findings} == {
        "web-cookie-sem-secure",
        "web-cookie-sem-httponly",
        "web-cookie-sem-samesite",
    }
    assert all("segredo123" not in f.snippet for f in result.findings)


def test_protected_and_deleted_cookies_are_fine() -> None:
    headers = [
        *SECURE_HEADERS.items(),
        ("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax"),
        ("Set-Cookie", "antigo=; Max-Age=0"),
    ]

    assert web_headers.check("exemplo.com", transport=site(headers)).findings == []


def test_reflected_origin_with_credentials_is_high() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"Location": "https://exemplo.com/"})
        headers = {
            **SECURE_HEADERS,
            "Access-Control-Allow-Origin": request.headers["origin"],
            "Access-Control-Allow-Credentials": "true",
        }
        return httpx.Response(200, headers=headers)

    result = web_headers.check("exemplo.com", transport=httpx.MockTransport(handle))

    assert [(f.rule_id, f.severity) for f in result.findings] == [
        ("web-cors-reflete-origem", Severity.HIGH)
    ]


def test_open_cors_is_only_informative() -> None:
    headers = {**SECURE_HEADERS, "Access-Control-Allow-Origin": "*"}

    result = web_headers.check("exemplo.com", transport=site(headers))

    assert [f.severity for f in result.findings] == [Severity.INFO]


def test_site_without_https_is_reported() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("recusado", request=request)
        return httpx.Response(200, headers={"Content-Type": "application/json"})

    result = web_headers.check("exemplo.com", transport=httpx.MockTransport(handle))

    assert "web-sem-https" in {f.rule_id for f in result.findings}
    assert result.url == "http://exemplo.com"


def test_bad_certificate_is_a_finding_and_an_incomplete_scan() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]", request=request)

    result = web_headers.check("exemplo.com", transport=httpx.MockTransport(handle))

    assert [f.rule_id for f in result.findings] == ["web-certificado-invalido"]
    assert result.incomplete


def test_unreachable_site_is_incomplete_not_clean() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("recusado", request=request)

    result = web_headers.check("exemplo.com", transport=httpx.MockTransport(handle))

    assert result.findings == []
    assert result.incomplete
    assert result.warnings


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1",
     "0.0.0.0", "100.64.0.1", "fd00::1"],  # noqa: S104
)  # fmt: skip
def test_private_addresses_are_not_public(address: str) -> None:
    assert not fetch.is_public(address)


@pytest.mark.parametrize("address", ["93.184.216.34", "2606:4700:4700::1111"])
def test_public_addresses(address: str) -> None:
    assert fetch.is_public(address)


def refuse(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"não deveria ter saído: {request.url}")


@pytest.mark.parametrize(
    ("url", "addresses", "kind"),
    [
        ("http://interno.exemplo", ["10.0.0.1"], "blocked"),
        ("http://misto.exemplo", ["93.184.216.34", "127.0.0.1"], "blocked"),
        ("http://exemplo.com:6379", ["93.184.216.34"], "blocked"),
        ("ftp://exemplo.com", ["93.184.216.34"], "url"),
        ("http://a:b@exemplo.com", ["93.184.216.34"], "url"),
    ],
)
def test_platform_refuses_dangerous_targets(url: str, addresses: list[str], kind: str) -> None:
    with pytest.raises(fetch.FetchError) as error:
        fetch.fetch(
            url,
            allow_private=False,
            transport=httpx.MockTransport(refuse),
            resolver=lambda host, port: addresses,
        )

    assert error.value.kind == kind


def test_platform_connects_to_the_checked_address() -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    response = fetch.fetch(
        "https://exemplo.com/pagina",
        allow_private=False,
        transport=httpx.MockTransport(handle),
        resolver=public,
    )

    assert seen[0].url.host == "93.184.216.34"
    assert seen[0].headers["host"] == "exemplo.com"
    assert seen[0].extensions["sni_hostname"] == "exemplo.com"
    assert response.url == "https://exemplo.com/pagina"


def test_redirect_to_internal_network_is_blocked() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://interno.exemplo/"})

    def resolver(host: str, port: int) -> list[str]:
        return ["127.0.0.1"] if host == "interno.exemplo" else ["93.184.216.34"]

    with pytest.raises(fetch.FetchError) as error:
        fetch.fetch(
            "https://exemplo.com",
            allow_private=False,
            transport=httpx.MockTransport(handle),
            resolver=resolver,
        )

    assert error.value.kind == "blocked"


def test_redirect_loop_ends() -> None:
    loop = httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": "/"}))

    with pytest.raises(fetch.FetchError):
        fetch.fetch("https://exemplo.com", allow_private=True, transport=loop)
