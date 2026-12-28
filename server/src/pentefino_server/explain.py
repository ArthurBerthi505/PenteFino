"""Explicação detalhada de uma regra, gerada pelo Claude e guardada para os próximos.

Vai para a API só o texto da própria regra, que é público. Nenhum código, caminho ou dado de
usuário é enviado. É opcional: sem `PENTEFINO_EXPLANATIONS`, vale a explicação fixa de cada regra.
"""

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentefino.core import rules
from pentefino.scanners import generic, secrets
from pentefino_server import logs
from pentefino_server.limits import Gate
from pentefino_server.models import RuleExplanation

MODEL = "claude-opus-5-6"
# Cada geração é cobrada: estes limites seguram o gasto e as threads.
MAX_GENERATIONS = 3
REQUESTS_PER_HOUR = 10
FAILURE_PAUSE = 300.0

_SYSTEM = """\
Você explica falhas de segurança para quem está começando a programar, em português do Brasil.
A pessoa acabou de ver, em um relatório, a falha descrita abaixo e já leu o resumo de uma frase.
Escreva o que falta para ela entender de verdade: por que isso é um problema, como alguém se
aproveitaria disso (em linhas gerais, sem passo a passo de ataque), como corrigir e como conferir
que ficou corrigido. Baseie-se na descrição; você não viu o código da pessoa, então não suponha
nada sobre ele. Responda só com a explicação, em texto simples com parágrafos curtos, sem títulos
nem marcação Markdown, em até 300 palavras."""


class ExplanationUnavailable(Exception):
    """Não há explicação detalhada agora. A mensagem vai para o usuário."""


@dataclass(frozen=True, slots=True)
class RuleText:
    title: str
    explanation: str
    remediation: str
    example: str | None = None
    reference: str | None = None
    language: str | None = None


@cache
def catalog() -> dict[str, RuleText]:
    """As regras com texto fixo: as de código e site (YAML) e as de formato de segredo."""
    found = {
        rule.id: RuleText(
            rule.title,
            rule.explanation,
            rule.remediation,
            rule.example,
            rule.reference,
            rule.language,
        )
        for rule in rules.load_builtin()
    }
    for secret in secrets.RULES:
        found[secret.id] = RuleText(secret.title, secret.explanation, secret.remediation)
    found[generic.GENERIC_RULE_ID] = RuleText(
        "Possível segredo no código",
        "Uma senha ou chave escrita no código dá a quem o lê, ou lê o histórico do Git, o mesmo "
        "acesso que ela dá.",
        "Troque a senha ou chave e carregue a nova por variável de ambiente ou cofre de segredos.",
    )
    found["vulnerable-dependency"] = RuleText(
        "Dependência com falha conhecida",
        "O projeto usa uma versão de biblioteca com vulnerabilidade publicada.",
        "Atualize para uma versão corrigida e confira o arquivo de trava das dependências.",
    )
    return found


def _prompt(rule: RuleText) -> str:
    parts = [
        f"Falha: {rule.title}",
        f"Resumo: {rule.explanation}",
        f"Correção resumida: {rule.remediation}",
    ]
    if rule.language and rule.language not in ("any", "web"):
        parts.append(f"Linguagem: {rule.language}")
    if rule.reference:
        parts.append(f"Referência: {rule.reference}")
    if rule.example:
        parts.append(f"Exemplo de correção:\n{rule.example}")
    return "\n".join(parts)


class Explainer:
    """`client` é um `anthropic.Anthropic`; sem ele, um é criado no primeiro uso."""

    def __init__(self, client: Any = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.client = client
        self.clock = clock
        self._gate = Gate(MAX_GENERATIONS)
        self._lock = threading.Lock()
        self._paused: dict[str, float] = {}
        self._requests: dict[int, list[float]] = {}

    @contextmanager
    def allow(self, rule_id: str, user_id: int) -> Iterator[None]:
        """Uma geração por regra, poucas por pessoa, e uma pausa depois de uma falha."""
        with self._gate.enter(rule_id) as free:
            if not free:
                raise ExplanationUnavailable("há explicações sendo geradas; tente em instantes")
            with self._lock:
                moment = self.clock()
                if self._paused.get(rule_id, 0) > moment:
                    raise ExplanationUnavailable("não deu para gerar agora; tente mais tarde")
                recent = [at for at in self._requests.get(user_id, []) if at > moment - 3600]
                if len(recent) >= REQUESTS_PER_HOUR:
                    raise ExplanationUnavailable("muitas explicações pedidas; tente mais tarde")
                self._requests[user_id] = [*recent, moment]
            try:
                yield
            except ExplanationUnavailable:
                with self._lock:
                    self._paused[rule_id] = self.clock() + FAILURE_PAUSE
                raise

    def generate(self, rule: RuleText) -> tuple[str, str]:
        """Devolve o texto e o modelo que o escreveu."""
        try:
            import anthropic
        except ImportError:
            raise ExplanationUnavailable(
                "as explicações detalhadas não estão instaladas neste servidor"
            ) from None

        try:
            if self.client is None:
                self.client = anthropic.Anthropic(timeout=90.0)
            response = self.client.beta.messages.create(
                model=MODEL,
                max_tokens=16000,
                # Se o modelo recusar por política, a própria API tenta o modelo reserva.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                output_config={"effort": "low"},
                system=_SYSTEM,
                messages=[{"role": "user", "content": _prompt(rule)}],
            )
        except anthropic.RateLimitError:
            raise ExplanationUnavailable(
                "muitos pedidos agora; tente de novo em alguns minutos"
            ) from None
        except anthropic.APIConnectionError:
            raise ExplanationUnavailable("não foi possível falar com o serviço") from None
        except (anthropic.AnthropicError, TypeError):
            # Inclui credencial ausente ou inválida: o detalhe vai para o log, não para a tela.
            logs.log.exception("falha ao gerar explicação")
            raise ExplanationUnavailable(
                "as explicações detalhadas não estão disponíveis agora"
            ) from None

        text = "".join(block.text for block in response.content if block.type == "text").strip()
        if response.stop_reason != "end_turn" or not text:
            logs.log.warning("explicação descartada: %s", response.stop_reason)
            raise ExplanationUnavailable("não foi possível gerar a explicação desta regra")
        return text, str(response.model)


def explanation_for(
    db: Session, rule_id: str, explainer: Explainer, user_id: int
) -> RuleExplanation:
    """Do cache ou, na primeira vez, gerada agora. `KeyError` se a regra não existe."""
    rule = catalog()[rule_id]
    cached = db.get(RuleExplanation, rule_id)
    if cached is not None:
        return cached
    db.commit()  # a geração demora: sem conexão presa enquanto isso
    with explainer.allow(rule_id, user_id):
        text, model = explainer.generate(rule)
    entry = RuleExplanation(rule_id=rule_id, text=text, model=model)
    db.add(entry)
    try:
        db.commit()
    except IntegrityError:
        # Dois pedidos ao mesmo tempo: fica o que chegou primeiro.
        db.rollback()
        return db.get_one(RuleExplanation, rule_id)
    return entry
