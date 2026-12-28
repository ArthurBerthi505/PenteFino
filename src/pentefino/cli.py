"""Linha de comando."""

import io
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from pentefino import __version__
from pentefino.core import engine
from pentefino.core.models import ScanResult, Severity
from pentefino.reporters import html_report, json_report, markdown_report, terminal
from pentefino.scanners import web_headers

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    # Um traceback com variáveis locais poderia imprimir o conteúdo de arquivos com segredos.
    pretty_exceptions_show_locals=False,
)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"
    MARKDOWN = "markdown"


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Formato do relatório.")]
OutputOption = Annotated[
    Path | None,
    typer.Option("--output", "-o", dir_okay=False, help="Grava o relatório neste arquivo."),
]
FailOption = Annotated[
    FailOn,
    typer.Option("--fail-on", help="Gravidade a partir da qual o código de saída é 1."),
]
IgnoreOption = Annotated[
    bool, typer.Option("--ignore/--no-ignore", help="Respeita o arquivo .pentefinoignore.")
]


def _emit(
    result: ScanResult, output_format: OutputFormat, output: Path | None, target: str
) -> None:
    if output_format is OutputFormat.TERMINAL:
        if output is None:
            terminal.render(result, Console())
            return
        with output.open("w", encoding="utf-8") as handle:
            terminal.render(result, Console(file=handle, width=100))
    else:
        text = {
            OutputFormat.JSON: lambda: json_report.render(result),
            OutputFormat.HTML: lambda: html_report.render(result, target),
            OutputFormat.MARKDOWN: lambda: markdown_report.render(result),
        }[output_format]()
        if output is None:
            typer.echo(text)
            return
        output.write_text(text, encoding="utf-8")
    typer.echo(f"Relatório gravado em {output}", err=True)


def _finish(result: ScanResult, fail_on: FailOn) -> None:
    threshold = Severity[fail_on.name]
    if any(finding.severity >= threshold for finding in result.findings):
        raise typer.Exit(code=1)
    if result.incomplete:
        raise typer.Exit(code=3)


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"pentefino {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Mostra a versão e sai."
        ),
    ] = False,
) -> None:
    """Encontra falhas de segurança no seu código e explica como corrigir."""
    # Um caractere que o console não representa não pode derrubar o relatório.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, help="Pasta ou arquivo a analisar.")] = Path(
        "."
    ),
    output_format: FormatOption = OutputFormat.TERMINAL,
    output: OutputOption = None,
    fail_on: FailOption = FailOn.CRITICAL,
    history: Annotated[
        bool,
        typer.Option("--history/--no-history", help="Analisa também o histórico do Git."),
    ] = True,
    ignore: IgnoreOption = True,
    dependencies: Annotated[
        bool,
        typer.Option(
            "--deps/--no-deps", help="Confere as dependências no OSV.dev (envia nome e versão)."
        ),
    ] = True,
    code: Annotated[
        bool,
        typer.Option("--code/--no-code", help="Procura padrões de código inseguro."),
    ] = True,
) -> None:
    """Procura segredos, código inseguro e dependências vulneráveis em PATH.

    Sai com código 1 se houver achado crítico (veja --fail-on) e 3 se alguma verificação não pôde
    ser feita.
    """
    result = engine.scan(path, history=history, ignore=ignore, dependencies=dependencies, code=code)
    _emit(result, output_format, output, path.resolve().name)
    _finish(result, fail_on)


@app.command()
def site(
    address: Annotated[str, typer.Argument(help="Endereço do site, como exemplo.com.br.")],
    output_format: FormatOption = OutputFormat.TERMINAL,
    output: OutputOption = None,
    fail_on: FailOption = FailOn.CRITICAL,
    ignore: IgnoreOption = True,
) -> None:
    """Confere HTTPS, cabeçalhos de segurança, cookies e CORS de um site.

    Faz só requisições comuns, como um navegador. Use em sites seus ou que você tem autorização
    para avaliar.
    """
    result = web_headers.check(address)
    if ignore:
        ids = engine.load_ignore_rules(Path("."), result).ids
        result.ignored = [f for f in result.findings if f.id in ids]
        result.findings = [f for f in result.findings if f.id not in ids]
    _emit(result, output_format, output, result.url or address)
    _finish(result, fail_on)
