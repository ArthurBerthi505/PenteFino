"""Carrega e valida as regras em YAML de `pentefino/rules`.

Uma regra diz o que procurar (`match`) e como explicar o achado. Erro de digitação em uma regra
falha na carga, e não em silêncio durante a análise.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

import yaml

from pentefino.core.models import Severity

LANGUAGES = frozenset({"python", "javascript", "php", "any", "web"})
ARGUMENT_KINDS = frozenset({"any", "dynamic", "user-input", "sql", "password", "personal-data"})


class RuleError(ValueError):
    """Regra mal escrita."""


@dataclass(frozen=True, slots=True)
class Match:
    """O que procurar. Os campos usados dependem da linguagem."""

    # Python: analisado pela árvore sintática.
    call: frozenset[str] = frozenset()
    method: frozenset[str] = frozenset()
    receiver: frozenset[str] = frozenset()
    assign: frozenset[str] = frozenset()
    value: object = None
    keyword: tuple[tuple[str, object], ...] = ()
    disables: frozenset[str] = frozenset()
    unless_uses: frozenset[str] = frozenset()
    # JavaScript e PHP: expressões regulares sobre o código sem comentários.
    regex: re.Pattern[str] | None = None
    call_regex: re.Pattern[str] | None = None
    assign_regex: re.Pattern[str] | None = None
    sql: bool = False
    position: int = 0
    sanitizers: tuple[str, ...] = ()
    unless: re.Pattern[str] | None = None
    context: str | None = None
    unless_context: str | None = None
    requires: str | None = None
    validate: str | None = None
    # Comuns.
    argument: str = "any"
    files: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    language: str
    title: str
    severity: Severity
    explanation: str
    remediation: str
    match: Match
    severity_on_input: Severity | None = None
    example: str | None = None
    reference: str | None = None


_SETS = ("call", "method", "receiver", "assign", "disables", "unless_uses")
_PATTERNS = ("regex", "call_regex", "assign_regex", "unless")
_TUPLES = ("sanitizers", "files")
_PLAIN = ("value", "sql", "position", "context", "unless_context", "requires", "validate")
_RULE_KEYS = frozenset(
    {
        "id",
        "language",
        "title",
        "severity",
        "severity_on_input",
        "explanation",
        "remediation",
        "example",
        "reference",
        "match",
    }
)


def _severity(name: str) -> Severity:
    try:
        return Severity[name.upper()]
    except KeyError:
        raise RuleError(f"gravidade desconhecida: {name}") from None


def _match(data: Mapping[str, Any]) -> Match:
    known = {*_SETS, *_PATTERNS, *_TUPLES, *_PLAIN, "keyword", "argument"}
    if unknown := set(data) - known:
        raise RuleError(f"campos desconhecidos em match: {sorted(unknown)}")
    fields: dict[str, Any] = {key: data[key] for key in _PLAIN if key in data}
    fields.update({key: frozenset(data[key]) for key in _SETS if key in data})
    fields.update({key: tuple(data[key]) for key in _TUPLES if key in data})
    for key in _PATTERNS:
        if key in data:
            fields[key] = re.compile(data[key])
    if "keyword" in data:
        fields["keyword"] = tuple(data["keyword"].items())
    if (argument := data.get("argument", "any")) not in ARGUMENT_KINDS:
        raise RuleError(f"tipo de argumento desconhecido: {argument}")
    fields["argument"] = argument
    return Match(**fields)


def parse(text: str) -> list[Rule]:
    """Lê o conteúdo de um arquivo de regras."""
    document = yaml.safe_load(text)
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        raise RuleError("o arquivo precisa de uma lista `rules`")

    rules = []
    for data in document["rules"]:
        identifier = data.get("id", "<sem id>")
        try:
            if unknown := set(data) - _RULE_KEYS:
                raise RuleError(f"campos desconhecidos: {sorted(unknown)}")
            if data["language"] not in LANGUAGES:
                raise RuleError(f"linguagem desconhecida: {data['language']}")
            on_input = data.get("severity_on_input")
            rules.append(
                Rule(
                    id=data["id"],
                    language=data["language"],
                    title=data["title"],
                    severity=_severity(data["severity"]),
                    severity_on_input=_severity(on_input) if on_input else None,
                    explanation=data["explanation"].strip(),
                    remediation=data["remediation"].strip(),
                    example=data["example"].rstrip() if "example" in data else None,
                    reference=data.get("reference"),
                    match=_match(data.get("match", {})),
                )
            )
        except KeyError as error:
            raise RuleError(f"regra {identifier}: falta o campo {error}") from None
        except (RuleError, re.error, TypeError) as error:
            raise RuleError(f"regra {identifier}: {error}") from None
    return rules


@cache
def load_builtin() -> tuple[Rule, ...]:
    """Todas as regras que vêm com o PenteFino."""
    rules: list[Rule] = []
    folder = resources.files("pentefino.rules")
    for entry in sorted(folder.iterdir(), key=lambda item: item.name):
        if entry.name.endswith(".yaml"):
            rules.extend(parse(entry.read_text(encoding="utf-8")))
    ids = [rule.id for rule in rules]
    if duplicated := {i for i in ids if ids.count(i) > 1}:
        raise RuleError(f"ids repetidos: {sorted(duplicated)}")
    return tuple(rules)


def by_language(language: str) -> tuple[Rule, ...]:
    return tuple(rule for rule in load_builtin() if rule.language == language)
