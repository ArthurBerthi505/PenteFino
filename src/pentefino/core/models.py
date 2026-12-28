"""Modelos de dados compartilhados por scanners e relatórios."""

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Gravidade de um achado. Quanto maior o valor, mais grave."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return _LABELS[self]


_LABELS = {
    Severity.INFO: "info",
    Severity.LOW: "baixa",
    Severity.MEDIUM: "média",
    Severity.HIGH: "alta",
    Severity.CRITICAL: "crítica",
}


@dataclass(frozen=True, slots=True)
class Finding:
    """Uma falha encontrada.

    `snippet` já chega mascarado: o valor completo de um segredo nunca é guardado aqui.
    """

    rule_id: str
    title: str
    severity: Severity
    path: str
    line: int
    snippet: str
    explanation: str
    remediation: str
    example: str | None = None
    """Exemplo de como corrigir."""
    reference: str | None = None
    """Categoria conhecida da falha (CWE, OWASP, LGPD)."""
    commit: str | None = None
    """Commit em que o achado entrou no histórico, quando ele está lá."""
    commit_date: str | None = None
    current: bool = True
    """Falso quando o achado só existe no histórico, não nos arquivos atuais."""
    fingerprint: str = field(default="", repr=False, compare=False)
    """Hash do valor, só para reconhecer o mesmo segredo. Não sai em nenhum relatório."""
    anchor: str = field(default="", repr=False, compare=False)
    """Onde o achado está (arquivo e nome), quando o `id` não pode vir do valor."""

    @property
    def id(self) -> str:
        """Código usado no `.pentefinoignore`, que é um arquivo versionado.

        Para chaves longas e aleatórias vem do valor, e continua o mesmo se o arquivo mudar. Para
        o que pode ser uma senha fraca vem do `anchor`: um hash do valor permitiria adivinhá-la.
        """
        return self._digest(self.anchor or self.fingerprint)

    @property
    def key(self) -> str:
        """Distingue um valor de outro durante a análise. Nunca vai para relatório ou arquivo."""
        return self._digest(self.fingerprint)

    def _digest(self, basis: str) -> str:
        basis = basis or f"{self.path}:{self.line}"
        return hashlib.sha256(f"{self.rule_id}:{basis}".encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, object]:
        data = {"id": self.id, **asdict(self), "severity": self.severity.name.lower()}
        del data["fingerprint"], data["anchor"]
        return data


@dataclass(frozen=True, slots=True)
class SkippedFile:
    """Arquivo que ficou fora da análise, e por quê."""

    path: str
    reason: str


@dataclass(slots=True)
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped: list[SkippedFile] = field(default_factory=list)
    commits_scanned: int | None = None
    """`None` quando o histórico não foi analisado."""
    warnings: list[str] = field(default_factory=list)
    ignored: list[Finding] = field(default_factory=list)
    """Achados calados pelo `.pentefinoignore`. Não contam para o código de saída."""
    dependencies_checked: int | None = None
    """`None` quando nenhuma dependência foi conferida."""
    incomplete: bool = False
    """Uma verificação pedida não pôde ser feita: a falta de achados não quer dizer nada."""
    url: str | None = None
    """Endereço conferido, quando o alvo é um site."""

    @property
    def has_critical(self) -> bool:
        return any(finding.severity is Severity.CRITICAL for finding in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "files_scanned": self.files_scanned,
            "commits_scanned": self.commits_scanned,
            "dependencies_checked": self.dependencies_checked,
            "incomplete": self.incomplete,
            "warnings": self.warnings,
            "findings": [finding.to_dict() for finding in self.findings],
            "ignored": [finding.to_dict() for finding in self.ignored],
            "skipped": [asdict(item) for item in self.skipped],
        }
