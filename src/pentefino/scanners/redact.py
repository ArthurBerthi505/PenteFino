"""Mascara segredos e dados pessoais nos trechos de código que aparecem nos relatórios.

Os achados de análise de código mostram a linha com problema, e essa linha pode ter uma senha ou
um CPF. Nada disso pode sair no relatório nem ser guardado.
"""

import re

from pentefino.scanners.generic import find_generic, shannon_entropy
from pentefino.scanners.secrets import RULES

MASK = "****"
MAX_SNIPPET = 160

_CPF = re.compile(r"(?<![\d.])\d{3}\.\d{3}\.\d{3}-\d{2}(?![\d-])")
_URL_PASSWORD = re.compile(r"(?P<start>://[^/\s:@\"']{1,100}:)[^/\s@\"']{1,200}(?=@)")
_SENSITIVE_LINE = re.compile(r"(?i)password|passwd|pwd|senha|secret|token|api_?key|credential")
# Uma senha escrita dentro de um comando SQL ou de uma comparação.
_ASSIGNED = re.compile(
    r"(?i)(?P<start>(?:password|passwd|pwd|senha|secret|token|api_?key)\w*[\"']?\]?\s*"
    r"(?:===?|!==?|=|:)\s*)(?P<quote>[\"'])(?P<value>[^\"'$\s{}]+)(?P=quote)"
)
_LITERAL = re.compile(r"(?P<quote>[\"'`])(?P<value>[^\"'`\s$]{6,})(?P=quote)")
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+_=-]{32,}")
# Nome de campo, como em `request.args["password"]`: não é o valor.
_FIELD_NAME = re.compile(
    r"(?i)^[a-z_.-]*(?:password|passwd|pwd|senha|secret|token|key|email|user|login)[a-z_.-]*$"
)


def _mask_literal(match: re.Match[str]) -> str:
    if _FIELD_NAME.match(match["value"]):
        return match[0]
    return f"{match['quote']}{MASK}{match['quote']}"


def redact(line: str) -> str:
    """Devolve a linha sem segredos nem CPF, aparada e com tamanho limitado."""
    text = line.strip()
    for rule in RULES:
        if "secret" in rule.pattern.groupindex:
            for match in reversed(list(rule.pattern.finditer(text))):
                start, end = match.span("secret")
                text = text[:start] + MASK + text[end:]
    for found in find_generic("linha.py", text):
        text = text.replace(found.value, MASK)
    text = _URL_PASSWORD.sub(rf"\g<start>{MASK}", text)
    text = _ASSIGNED.sub(rf"\g<start>\g<quote>{MASK}\g<quote>", text)
    if _SENSITIVE_LINE.search(text):
        text = _LITERAL.sub(_mask_literal, text)
    text = _LONG_TOKEN.sub(
        lambda m: MASK if shannon_entropy(m[0]) > 4 else m[0],
        text,
    )
    text = _CPF.sub("***.***.***-**", text)
    if len(text) > MAX_SNIPPET:
        text = text[: MAX_SNIPPET - 1] + "…"
    return text
