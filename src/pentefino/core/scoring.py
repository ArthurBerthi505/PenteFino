"""Nota de A a F.

Começa em 100 e desconta por achado. Várias ocorrências da mesma regra pesam menos que falhas
diferentes, e a pior gravidade presente limita a nota: com uma falha crítica, nada acima de D.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from pentefino.core.models import Finding, ScanResult, Severity

_PENALTY = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 7.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}
_CEILING = {Severity.CRITICAL: 59, Severity.HIGH: 85, Severity.MEDIUM: 89}
_REPEAT_LIMIT = 3
_GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"))


@dataclass(frozen=True, slots=True)
class Grade:
    letter: str
    score: int
    partial: bool = False
    """Alguma verificação não pôde ser feita: a nota real pode ser pior."""


def score(findings: Sequence[Finding]) -> int:
    by_rule: dict[str, list[float]] = defaultdict(list)
    for finding in findings:
        by_rule[finding.rule_id].append(_PENALTY[finding.severity])
    lost = 0.0
    for penalties in by_rule.values():
        worst, *others = sorted(penalties, reverse=True)
        lost += min(worst + sum(others) / 2, worst * _REPEAT_LIMIT)
    value = max(0, round(100 - lost))
    if findings:
        value = min(value, _CEILING.get(max(f.severity for f in findings), 100))
    return value


def letter(value: int) -> str:
    return next((grade for minimum, grade in _GRADES if value >= minimum), "F")


def grade(result: ScanResult) -> Grade | None:
    """`None` quando nada foi analisado: não há nota para o que não foi visto."""
    analyzed = result.files_scanned > 0 or (result.url is not None and not result.incomplete)
    if not analyzed and not result.findings:
        return None
    value = score(result.findings)
    return Grade(letter(value), value, partial=result.incomplete)
