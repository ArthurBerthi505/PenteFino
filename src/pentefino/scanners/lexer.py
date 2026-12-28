"""Separa código, texto e comentário em JavaScript/TypeScript e PHP.

Não é um analisador completo: só o bastante para que as regras não confundam um comentário ou um
texto com código, e para achar onde uma expressão termina.
"""

from dataclasses import dataclass

_MAX_NESTING = 20
# Depois destes, uma `/` abre uma expressão regular, e não uma divisão.
_BEFORE_REGEX = frozenset("(,=:[!&|?{};+-*%<>~^")
_WORDS_BEFORE_REGEX = ("return", "typeof", "case", "of", "in", "new", "delete", "void", "throw")


@dataclass(frozen=True, slots=True)
class Literal:
    start: int
    """Posição da aspa que abre."""
    end: int
    """Posição seguinte à aspa que fecha."""
    quote: str
    text: str
    interpolations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Source:
    """O arquivo em três visões do mesmo tamanho, com as mesmas posições."""

    code: str
    """Sem comentários."""
    skeleton: str
    """Sem comentários e com o miolo dos textos apagado: só a estrutura."""
    literals: tuple[Literal, ...]


class _Lexer:
    def __init__(self, content: str, *, php: bool) -> None:
        self.content = content
        self.php = php
        self.code = list(content)
        self.skeleton = list(content)
        self.literals: list[Literal] = []

    def blank(self, start: int, end: int, *, code: bool = False) -> None:
        for index in range(start, min(end, len(self.content))):
            if self.content[index] != "\n":
                self.skeleton[index] = " "
                if code:
                    self.code[index] = " "
            elif not code:
                # Um texto de várias linhas não termina a expressão em que está.
                self.skeleton[index] = " "

    def scan(self, start: int, end: int, *, until_brace: bool = False, depth: int = 0) -> int:
        """Percorre código. Com `until_brace`, para na `}` que fecha uma interpolação."""
        content = self.content
        index = start
        braces = 0
        while index < end:
            char = content[index]
            pair = content[index : index + 2]
            if pair == "//" or (self.php and char == "#" and pair != "#["):
                stop = content.find("\n", index, end)
                stop = end if stop == -1 else stop
                if self.php and (close := content.find("?>", index, stop)) != -1:
                    stop = close
                self.blank(index, stop, code=True)
                index = stop
                continue
            if self.php and pair == "?>":
                return index
            if pair == "/*":
                found = content.find("*/", index + 2, end)
                stop = end if found == -1 else found + 2
                self.blank(index, stop, code=True)
                index = stop
                continue
            if char in "\"'":
                index = self.string(index, end)
                continue
            if char == "`" and not self.php:
                index = self.template(index, end, depth)
                continue
            if char == "/" and not self.php and self.starts_regex(index):
                index = self.regex(index, end)
                continue
            if char == "{":
                braces += 1
            elif char == "}":
                if until_brace and braces == 0:
                    return index
                braces -= 1
            index += 1
        return index

    def php_block(self, opening: int) -> int:
        """Percorre um bloco `<?php ... ?>` e devolve a posição seguinte a ele."""
        content = self.content
        start = opening + 2
        for marker in ("<?php", "<?="):
            if content[opening : opening + len(marker)].lower() == marker:
                start = opening + len(marker)
        stop = self.scan(start, len(content))
        return min(stop + 2, len(content))

    def string(self, start: int, end: int) -> int:
        content = self.content
        quote = content[start]
        index = start + 1
        interpolations: list[str] = []
        while index < end:
            char = content[index]
            if char == "\\":
                index += 2
                continue
            if char == quote:
                break
            if char == "\n" and not self.php:  # aspas simples não passam de uma linha em JS
                self.blank(start + 1, index)
                self.literals.append(Literal(start, index, quote, content[start + 1 : index]))
                return index
            if self.php and quote == '"' and (name := _php_variable(content, index)):
                interpolations.append(name)
                index += len(name)
                continue
            index += 1
        stop = min(index, end)
        self.blank(start + 1, stop)
        self.literals.append(
            Literal(start, stop + 1, quote, content[start + 1 : stop], tuple(interpolations))
        )
        return stop + 1

    def template(self, start: int, end: int, depth: int) -> int:
        content = self.content
        index = start + 1
        piece = index
        interpolations: list[str] = []
        while index < end:
            char = content[index]
            if char == "\\":
                index += 2
                continue
            if char == "`":
                break
            if content.startswith("${", index) and depth < _MAX_NESTING:
                self.blank(piece, index + 2)  # o `${` não faz parte da expressão
                close = self.scan(index + 2, end, until_brace=True, depth=depth + 1)
                interpolations.append(content[index + 2 : close])
                self.blank(close, close + 1)
                index = close + 1
                piece = index
                continue
            index += 1
        stop = min(index, end)
        self.blank(piece, stop)
        self.literals.append(
            Literal(start, stop + 1, "`", content[start + 1 : stop], tuple(interpolations))
        )
        return stop + 1

    def starts_regex(self, index: int) -> bool:
        before = index - 1
        while before >= 0 and self.content[before] in " \t\r\n":
            before -= 1
        if before < 0 or self.content[before] in _BEFORE_REGEX:
            # `</div>` em JSX não é expressão regular.
            return not (before >= 0 and self.content[before] == "<")
        tail = self.content[max(0, before - 7) : before + 1]
        return any(
            tail.endswith(word) and not tail[: -len(word)][-1:].isalnum()
            for word in _WORDS_BEFORE_REGEX
        )

    def regex(self, start: int, end: int) -> int:
        content = self.content
        index = start + 1
        in_class = False
        while index < end and content[index] != "\n":
            char = content[index]
            if char == "\\":
                index += 2
                continue
            if char == "[":
                in_class = True
            elif char == "]":
                in_class = False
            elif char == "/" and not in_class:
                self.blank(start + 1, index)
                return index + 1
            index += 1
        return start + 1  # não era uma expressão regular


def _php_variable(content: str, index: int) -> str:
    """O trecho `$nome` ou `{$...}` que começa em `index`, dentro de aspas duplas."""
    if content[index] == "$":
        end = index + 1
        while end < len(content) and (content[end].isalnum() or content[end] == "_"):
            end += 1
        if end > index + 1 and not content[index + 1].isdigit():
            while end < len(content) and content[end] == "[":
                close = content.find("]", end, end + 80)
                if close == -1:
                    break
                end = close + 1
            return content[index:end]
        return ""
    if content.startswith("{$", index):
        close = content.find("}", index, index + 200)
        return content[index : close + 1] if close != -1 else ""
    return ""


def lex(content: str, *, php: bool = False) -> Source:
    lexer = _Lexer(content, php=php)
    if not php:
        lexer.scan(0, len(content))
    else:
        # Fora de `<?php ... ?>` é HTML: um apóstrofo ali não abre um texto.
        position = 0
        while position < len(content):
            opening = content.find("<?", position)
            if opening == -1:
                lexer.blank(position, len(content), code=True)
                break
            lexer.blank(position, opening, code=True)
            position = lexer.php_block(opening)
    return Source("".join(lexer.code), "".join(lexer.skeleton), tuple(lexer.literals))
