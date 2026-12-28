"""Análise de Python pela árvore sintática (módulo `ast`). O código nunca é executado.

Olhar a árvore, e não o texto, evita falsos positivos: comentários e textos não contam, um
`from pickle import loads` é reconhecido, e um valor fixo não é confundido com um montado.
"""

import ast
import re
import warnings
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from pentefino.core.rules import Match, Rule
from pentefino.scanners.hits import Hit, is_password_name, is_personal_name, looks_like_sql

# Limites para que um arquivo malicioso (`x = x + x` repetido) não trave a análise.
_MAX_DEPTH = 60
_MAX_STEPS = 5_000
_USER_INPUT = re.compile(
    r"(?:^|\.)request\.(?:args|form|values|json|data|cookies|headers|files|GET|POST|body"
    r"|query_params|path_params|get_json)(?:\.|$)"
    r"|^sys\.argv(?:\.|$)"
)
# Conversões cujo resultado não carrega mais o texto original.
_SAFE_CALLS = frozenset(
    {
        "abs",
        "bool",
        "float",
        "int",
        "len",
        "UUID",
        "uuid.UUID",
        "shlex.quote",
        "html.escape",
        "markupsafe.escape",
        "secure_filename",
        "werkzeug.utils.secure_filename",
    }
)
_PLACEHOLDERS = frozenset({"?", "%s", ":?"})
_PASSWORD_HINT = re.compile(r"(?i)pass|pwd|senha")
_PERSONAL_HINT = re.compile(r"(?i)pass|pwd|senha|secret|token|cpf|rg|cartao|card|cvv")
_INPUT_HINT = re.compile(r"request|argv|input\(")

_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


@dataclass(slots=True)
class _Value:
    """O que se sabe de uma expressão sem executá-la."""

    dynamic: bool = False
    """Tem partes que só se conhece na execução."""
    built: bool = False
    """É um texto montado a partir de partes."""
    text: str = ""
    """As partes fixas, juntas."""
    tainted: bool = False
    names: set[str] = field(default_factory=set)


def _join(*values: _Value, built: bool = False) -> _Value:
    return _Value(
        dynamic=any(v.dynamic for v in values),
        built=built or any(v.built for v in values),
        text="".join(v.text for v in values),
        tainted=any(v.tainted for v in values),
        names=set().union(*(v.names for v in values)),
    )


def _dotted(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


_Assignments = dict[str, list[tuple[int, ast.expr, bool]]]
"""Por nome: linha, valor e se é um `+=`."""


@dataclass(slots=True)
class _Block:
    """O que interessa de um escopo: módulo, função ou classe."""

    calls: list[ast.Call] = field(default_factory=list)
    assigns: list[ast.Assign] = field(default_factory=list)
    names: _Assignments = field(default_factory=dict)


def _record(names: _Assignments, target: ast.expr, value: ast.expr, augmented: bool) -> None:
    if isinstance(target, ast.Name):
        names.setdefault(target.id, []).append((target.lineno, value, augmented))
    elif isinstance(target, ast.Tuple | ast.List):
        values = (
            value.elts
            if isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts)
            else [value] * len(target.elts)
        )
        for item, part in zip(target.elts, values, strict=True):
            _record(names, item, part, augmented)


def _index(tree: ast.Module) -> tuple[list[_Block], dict[str, str]]:
    """Percorre a árvore uma vez só. Devolve os escopos (o módulo primeiro) e os apelidos de
    importação: `import pickle as p` faz de `p.loads` um `pickle.loads`.
    """
    module = _Block()
    blocks = [module]
    aliases: dict[str, str] = {}
    stack: list[tuple[ast.AST, _Block]] = [(tree, module)]
    while stack:
        node, block = stack.pop()
        if isinstance(node, ast.Call):
            block.calls.append(node)
        elif isinstance(node, ast.Assign):
            block.assigns.append(node)
            for target in node.targets:
                _record(block.names, target, node.value, augmented=False)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _record(block.names, node.target, node.value, augmented=False)
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add):
            _record(block.names, node.target, node.value, augmented=True)
        elif isinstance(node, ast.Import):
            aliases.update({n.asname: n.name for n in node.names if n.asname})
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            aliases.update({n.asname or n.name: f"{node.module}.{n.name}" for n in node.names})
        elif isinstance(node, _SCOPES):
            block = _Block()
            blocks.append(block)
        for name in node._fields:
            child = getattr(node, name, None)
            if isinstance(child, list):
                stack.extend((item, block) for item in child if isinstance(item, ast.AST))
            elif isinstance(child, ast.AST) and child._fields:
                stack.append((child, block))
    for block in blocks:
        for entries in block.names.values():
            entries.sort(key=lambda entry: entry[0])
    return blocks, aliases


class _Analyzer:
    def __init__(self, tree: ast.Module, rules: Sequence[Rule]) -> None:
        self.rules = rules
        self.blocks, self.aliases = _index(tree)
        self.module = self.blocks[0].names
        self.steps = 0

    def run(self) -> Iterator[Hit]:
        for block in self.blocks:
            for call in block.calls:
                yield from self._call(call, block.names)
            for assign in block.assigns:
                yield from self._assign(assign)

    def resolve(self, node: ast.expr) -> str | None:
        name = _dotted(node)
        if name is None:
            return None
        head, _, rest = name.partition(".")
        head = self.aliases.get(head, head)
        return f"{head}.{rest}" if rest else head

    def _is_user_input(self, node: ast.expr) -> bool:
        raw = _dotted(node)
        return raw is not None and bool(_USER_INPUT.search(self.resolve(node) or raw))

    def evaluate(self, node: ast.expr, local: _Assignments, line: int, depth: int = 0) -> _Value:
        self.steps += 1
        if depth > _MAX_DEPTH or self.steps > _MAX_STEPS:
            return _Value(dynamic=True)
        next_ = depth + 1

        def of(child: ast.expr) -> _Value:
            return self.evaluate(child, local, line, next_)

        match node:
            case ast.Constant(value=str() as text):
                return _Value(text=text)
            case ast.Constant(value=bytes() as data):
                return _Value(text=data.decode("latin-1"))
            case ast.Constant():
                return _Value()
            case ast.JoinedStr(values=parts):
                return _join(*(of(part) for part in parts), built=True)
            case ast.FormattedValue(value=inner):
                return of(inner)
            case ast.BinOp(left=left, right=right):
                return _join(of(left), of(right), built=True)
            case ast.Name(id=identifier):
                return self._name(identifier, local, line, depth)
            case ast.Attribute(value=base, attr=attribute):
                if self._is_user_input(node):
                    return _Value(dynamic=True, tainted=True, names={attribute})
                if attribute.isupper():
                    return _Value(names={attribute})
                return _Value(dynamic=True, tainted=of(base).tainted, names={attribute})
            case ast.Subscript(value=base, slice=key):
                owner = of(base)
                names = set(owner.names)
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    names = {key.value}
                return _Value(dynamic=True, tainted=owner.tainted, names=names)
            case ast.Call():
                return self._result_of(node, local, line, depth)
            case ast.List(elts=items) | ast.Tuple(elts=items) | ast.Set(elts=items):
                return _join(*(of(item) for item in items))
            case ast.Dict(values=items):
                return _join(*(of(item) for item in items if item is not None))
            case ast.IfExp(body=body, orelse=orelse):
                return _join(of(body), of(orelse))
            case ast.BoolOp(values=items):
                return _join(*(of(item) for item in items))
            case ast.Await(value=inner) | ast.Starred(value=inner):
                return of(inner)
            case _:
                return _Value(dynamic=True)

    def _name(self, identifier: str, local: _Assignments, line: int, depth: int) -> _Value:
        if identifier.isupper():  # constante por convenção
            return _Value(names={identifier})
        for table in (local, self.module):
            history = [entry for entry in table.get(identifier, ()) if entry[0] <= line]
            plain = [index for index, entry in enumerate(history) if not entry[2]]
            if not plain:
                continue
            parts = [
                self.evaluate(value, local, at - 1, depth + 1)
                for at, value, _ in history[plain[-1] :]
            ]
            result = _join(*parts, built=len(parts) > 1)
            result.names.add(identifier)
            return result
        return _Value(dynamic=True, names={identifier})

    def _result_of(self, node: ast.Call, local: _Assignments, line: int, depth: int) -> _Value:
        def of(child: ast.expr) -> _Value:
            return self.evaluate(child, local, line, depth + 1)

        name = self.resolve(node.func) or ""
        if name in _SAFE_CALLS:
            return _Value()
        arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
        if name == "input":
            return _Value(dynamic=True, tainted=True)

        if isinstance(node.func, ast.Attribute):
            base = node.func.value
            if node.func.attr == "format":
                template = of(base)
                if template.text:
                    return _join(template, *(of(arg) for arg in arguments), built=True)
            if node.func.attr == "join" and isinstance(base, ast.Constant) and node.args:
                if _only_placeholders(node.args[0]):
                    return _Value(built=True)
                return _join(of(base), of(node.args[0]), built=True)

        parts = [of(arg) for arg in arguments]
        tainted = any(part.tainted for part in parts)
        names = set().union(*(part.names for part in parts))
        if isinstance(node.func, ast.Attribute):
            owner = of(node.func.value)
            tainted = tainted or owner.tainted or self._is_user_input(node.func)
            names |= owner.names
        return _Value(dynamic=True, tainted=tainted, names=names)

    def _call(self, node: ast.Call, local: _Assignments) -> Iterator[Hit]:
        name = self.resolve(node.func) or ""
        attribute = node.func.attr if isinstance(node.func, ast.Attribute) else None
        receiver = None
        if isinstance(node.func, ast.Attribute) and (owner := _dotted(node.func.value)):
            receiver = owner.rsplit(".", 1)[-1]

        for rule in self.rules:
            spec = rule.match
            if not spec.call and not spec.method:
                continue
            by_name = name in spec.call
            by_method = attribute in spec.method and (
                not spec.receiver or receiver in spec.receiver
            )
            if not (by_name or by_method):
                continue
            if not self._keywords_match(node, spec):
                continue
            yield from self._argument(node, local, rule)

    def _keywords_match(self, node: ast.Call, spec: Match) -> bool:
        given = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        for name, expected in spec.keyword:
            value = given.get(name)
            if not (isinstance(value, ast.Constant) and value.value is expected):
                return False
        if spec.disables and not self._disables(given, spec.disables):
            return False
        if spec.unless_uses:
            for value in [*node.args, *given.values()]:
                if (self.resolve(value) or "").rsplit(".", 1)[-1] in spec.unless_uses:
                    return False
        return True

    def _disables(self, given: dict[str, ast.expr], names: frozenset[str]) -> bool:
        """`verify=False`, direto ou dentro de `options={...}`."""
        pairs: list[tuple[object, ast.expr]] = list(given.items())
        if isinstance(options := given.get("options"), ast.Dict):
            pairs += [
                (key.value, value)
                for key, value in zip(options.keys, options.values, strict=True)
                if isinstance(key, ast.Constant)
            ]
        return any(
            key in names and isinstance(value, ast.Constant) and value.value is False
            for key, value in pairs
        )

    def _argument(self, node: ast.Call, local: _Assignments, rule: Rule) -> Iterator[Hit]:
        kind = rule.match.argument
        line = node.lineno
        self.steps = 0
        if kind == "any":
            yield Hit(rule, line)
            return
        if not node.args and not node.keywords:
            return

        if kind in ("password", "personal-data"):
            values = [
                self.evaluate(arg, local, line)
                for arg in [*node.args, *(kw.value for kw in node.keywords)]
            ]
            names = set().union(*(value.names for value in values))
            check = is_password_name if kind == "password" else is_personal_name
            if any(check(name) for name in names):
                yield Hit(rule, line)
            return

        if not node.args:
            return
        value = self.evaluate(node.args[rule.match.position], local, line)
        matched = {
            "dynamic": value.dynamic,
            "user-input": value.tainted,
            "sql": value.built and value.dynamic and looks_like_sql(value.text),
        }[kind]
        if matched:
            yield Hit(rule, line, from_input=value.tainted)

    def _assign(self, node: ast.Assign) -> Iterator[Hit]:
        for rule in self.rules:
            spec = rule.match
            if not spec.assign:
                continue
            if not (isinstance(node.value, ast.Constant) and node.value.value is spec.value):
                continue
            if any(isinstance(t, ast.Name) and t.id in spec.assign for t in node.targets):
                yield Hit(rule, node.lineno)


def _only_placeholders(node: ast.expr) -> bool:
    """`",".join("?" * len(ids))` monta só marcadores de parâmetro, o que é seguro."""
    match node:
        case ast.BinOp(op=ast.Mult(), left=ast.Constant(value=str() as text)):
            return text in _PLACEHOLDERS
        case ast.BinOp(op=ast.Mult(), left=ast.List(elts=[ast.Constant(value=str() as text)])):
            return text in _PLACEHOLDERS
        case ast.GeneratorExp(elt=ast.Constant(value=str() as text)):
            return text in _PLACEHOLDERS
        case ast.ListComp(elt=ast.Constant(value=str() as text)):
            return text in _PLACEHOLDERS
        case _:
            return False


def _may_apply(rule: Rule, content: str) -> bool:
    """Se o arquivo menciona o que a regra procura. Evita ler a árvore à toa."""
    spec = rule.match
    named = {name.rsplit(".", 1)[-1] for name in (*spec.call, *spec.method, *spec.assign)}
    if not any(name in content for name in named):
        return False
    if not all(name in content for name, _ in spec.keyword):
        return False
    if spec.disables and not any(name in content for name in spec.disables):
        return False
    if spec.argument == "password":
        return bool(_PASSWORD_HINT.search(content))
    if spec.argument == "personal-data":
        return bool(_PERSONAL_HINT.search(content))
    if spec.argument == "user-input":
        return bool(_INPUT_HINT.search(content))
    return True


def analyze(path: str, content: str, rules: Sequence[Rule]) -> list[Hit] | None:
    """Achados do arquivo, ou `None` se o Python não pôde ser lido."""
    pure = PurePosixPath(path)
    active = [
        rule
        for rule in rules
        if (not rule.match.files or any(pure.match(glob) for glob in rule.match.files))
        and _may_apply(rule, content)
    ]
    if not active:
        return []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(content)
        return list(_Analyzer(tree, active).run())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
