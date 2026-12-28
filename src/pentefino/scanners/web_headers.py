"""Verificação passiva de um site: HTTPS, cabeçalhos de segurança, cookies e CORS.

Faz requisições comuns, como as de um navegador, e não tenta explorar nada.
"""

import re

import httpx

from pentefino.core import fetch, rules
from pentefino.core.models import Finding, ScanResult

# Uma origem que não existe: se o site a aceitar, aceita qualquer uma.
PROBE_ORIGIN = "https://cors-check.invalid"
MIN_HSTS_SECONDS = 180 * 24 * 60 * 60
_SESSION_COOKIE = re.compile(r"(?i)sess|sid$|^sid|auth|token|jwt|login|remember")
_VERSION = re.compile(r"\d+\.\d+")
_VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


class _Report:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.rules = {rule.id: rule for rule in rules.by_language("web")}

    def add(self, rule_id: str, url: str, evidence: str, detail: str = "") -> None:
        rule = self.rules[rule_id]
        origin = _origin(url)
        if len(evidence) > 160:
            evidence = evidence[:159] + "…"
        self.findings.append(
            Finding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                path=origin,
                line=0,
                snippet=evidence,
                explanation=rule.explanation,
                remediation=rule.remediation,
                example=rule.example,
                reference=rule.reference,
                fingerprint=f"{origin}:{detail}",
                anchor=f"{origin}:{detail}",
            )
        )


def _origin(url: str) -> str:
    """Sem caminho nem parâmetros, que podem carregar dados."""
    parsed = httpx.URL(url)
    return f"{parsed.scheme}://{parsed.netloc.decode('ascii')}"


def _directives(policy: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for part in policy.split(";"):
        words = part.split()
        if words:
            found.setdefault(words[0].lower(), [word.lower() for word in words[1:]])
    return found


def _is_weak_csp(directives: dict[str, list[str]]) -> bool:
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return True
    if "'unsafe-eval'" in sources:
        return True
    if "'strict-dynamic'" in sources:
        return False
    has_nonce = any(source.startswith(("'nonce-", "'sha")) for source in sources)
    if "'unsafe-inline'" in sources and not has_nonce:
        return True
    return any(source in ("*", "http:", "https:", "data:") for source in sources)


def _inside(url: httpx.URL, domain: str) -> bool:
    """O próprio domínio ou um subdomínio dele."""
    host = url.raw_host.decode("ascii").lower().rstrip(".")
    return host == domain or host.endswith(f".{domain}")


def _check_hsts(report: _Report, response: fetch.Response) -> None:
    url = response.url
    if not url.startswith("https://"):
        return
    hsts = response.headers.get("strict-transport-security")
    if hsts is None:
        report.add("web-sem-hsts", url, "Strict-Transport-Security: ausente")
        return
    age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
    if not age or int(age[1]) < MIN_HSTS_SECONDS:
        report.add("web-hsts-curto", url, f"Strict-Transport-Security: {hsts}")


def _check_headers(report: _Report, response: fetch.Response) -> None:
    url, headers = response.url, response.headers
    content_type = headers.get("content-type", "")
    is_page = not content_type or "html" in content_type

    _check_hsts(report, response)

    if "nosniff" not in headers.get("x-content-type-options", "").lower():
        report.add("web-sem-nosniff", url, "X-Content-Type-Options: ausente")

    if is_page:
        policy = headers.get("content-security-policy", "")
        directives = _directives(policy)
        if not policy:
            report.add("web-sem-csp", url, "Content-Security-Policy: ausente")
        elif _is_weak_csp(directives):
            report.add("web-csp-fraca", url, f"Content-Security-Policy: {policy}")

        frame = headers.get("x-frame-options", "").strip().lower()
        ancestors = directives.get("frame-ancestors")
        if frame not in ("deny", "sameorigin") and (ancestors is None or "*" in ancestors):
            report.add("web-clickjacking", url, "X-Frame-Options e frame-ancestors: ausentes")

        if "referrer-policy" not in headers:
            report.add("web-sem-referrer-policy", url, "Referrer-Policy: ausente")
        if "permissions-policy" not in headers:
            report.add("web-sem-permissions-policy", url, "Permissions-Policy: ausente")

    for name in _VERSION_HEADERS:
        value = headers.get(name, "")
        if _VERSION.search(value):
            report.add("web-versao-exposta", url, f"{name.title()}: {value}", name)

    allowed = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allowed in (PROBE_ORIGIN, "null") and credentials:
        report.add(
            "web-cors-reflete-origem",
            url,
            f"Access-Control-Allow-Origin: {allowed} (com credenciais)",
        )
    elif allowed in (PROBE_ORIGIN, "*"):
        report.add("web-cors-aberto", url, f"Access-Control-Allow-Origin: {allowed}")


def _check_cookies(report: _Report, response: fetch.Response) -> None:
    url = response.url
    for header in response.headers.get_list("set-cookie"):
        first, *attributes = header.split(";")
        name, _, value = first.partition("=")
        name = name.strip()
        flags = {item.partition("=")[0].strip().lower() for item in attributes}
        deleting = any(item.strip().lower() == "max-age=0" for item in attributes)
        if not name or not value.strip() or deleting:
            continue
        # O valor do cookie nunca aparece: ele pode ser a sessão de alguém.
        shown = "; ".join([f"Set-Cookie: {name}=****", *(a.strip() for a in attributes)])
        if url.startswith("https://") and "secure" not in flags:
            report.add("web-cookie-sem-secure", url, shown, name)
        if _SESSION_COOKIE.search(name) and "httponly" not in flags:
            report.add("web-cookie-sem-httponly", url, shown, name)
        if "samesite" not in flags:
            report.add("web-cookie-sem-samesite", url, shown, name)


def check(
    address: str,
    *,
    allow_private: bool = True,
    within: str | None = None,
    transport: httpx.BaseTransport | None = None,
    resolver: fetch.Resolver = fetch.resolve,
) -> ScanResult:
    """Confere o site em `address`. Sem `http://` ou `https://`, tenta HTTPS primeiro.

    Com `within`, os redirecionamentos só são seguidos dentro desse domínio: quem provou o controle
    de um domínio não ganha, com um redirecionamento, o direito de analisar outro.
    """
    explicit = "://" in address
    url = address if explicit else f"https://{address}"
    report = _Report()
    result = ScanResult(url=url)

    def get(target: str, *, follow: bool = True) -> fetch.Response:
        return fetch.fetch(
            target,
            allow_private=allow_private,
            headers={"Origin": PROBE_ORIGIN, "Accept": "text/html,*/*"},
            follow=follow,
            may_follow=None if within is None else lambda url: _inside(url, within),
            transport=transport,
            resolver=resolver,
        )

    try:
        try:
            response = get(url)
        except fetch.FetchError as error:
            if explicit or error.kind != "connect":
                raise
            url = f"http://{address}"
            response = get(url)
    except fetch.FetchError as error:
        if error.kind == "tls":
            report.add("web-certificado-invalido", url, str(error))
        result.warnings.append(f"O site não foi analisado: {error}.")
        result.incomplete = True
        result.findings = report.findings
        return result

    result.url = _origin(response.url)
    if response.url.startswith("http://"):
        report.add("web-sem-https", response.url, f"{_origin(response.url)} responde sem HTTPS")
    else:
        parsed = httpx.URL(response.url)
        if parsed.port is None:
            try:
                plain = get(f"http://{parsed.netloc.decode('ascii')}/", follow=False)
            except fetch.FetchError:
                pass  # a porta 80 fechada é uma resposta aceitável
            else:
                target = plain.headers.get("location", "")
                if not (300 <= plain.status < 400 and target.startswith("https://")):
                    report.add(
                        "web-http-sem-redirecionamento",
                        response.url,
                        f"HTTP respondeu {plain.status} sem redirecionar para HTTPS",
                    )

    location = response.headers.get("location")
    if within is not None and response.status in fetch.REDIRECTS and location:
        # A página está em outro domínio: só o que o domínio verificado respondeu é conferido.
        other = httpx.URL(response.url).join(location).host
        result.warnings.append(
            f"O site redireciona para {other}, fora do domínio verificado: essa página não foi "
            "conferida."
        )
        result.incomplete = True
        _check_hsts(report, response)
    else:
        _check_headers(report, response)
    _check_cookies(report, response)
    result.findings = sorted(report.findings, key=lambda f: (-f.severity, f.rule_id, f.snippet))
    return result
