# atlas: ignore-file  (this file defines the rules, so it names the patterns it looks for)
"""Python analysis that understands code instead of matching text.

The regex rules in ``code.py`` see one line at a time. This module parses the
file with Python's own ``ast`` module (the code is never run) and follows
values through a function, so it can tell these apart:

    query = f"SELECT * FROM users WHERE id = {uid}"
    db.execute(query)                                  # unsafe: built from uid

    query = "SELECT * FROM users WHERE id = ?"
    db.execute(query, (uid,))                          # safe: constant text

How it works, in three ideas:

1. Every expression is boiled down to a ``Value``: which *sources* it came from
   (a web request, model output), and which *uses* it would be risky in.
2. ``Flow`` walks the statements of a function in order and remembers the
   ``Value`` of each variable. Where branches meet, both possibilities are kept.
3. When a call is a *sink* (``execute``, ``eval``, ``open``...), the ``Value``
   of its argument decides whether to report.

It looks inside one function at a time. It doesn't follow values through calls
to your own functions, across files, or through object attributes set elsewhere.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, replace
from typing import Iterable

# ------------------------------------------------------------------ values

REQUEST, LLM = "request", "llm"  # the two untrusted sources
SOURCE_LABEL = {REQUEST: "Data from the web request", LLM: "Model output"}

# The kinds of use a value can be risky in. Cleaning is specific: shlex.quote()
# makes text safe for a shell, not for SQL.
USES = frozenset({"sql", "shell", "code", "path", "url"})
NONE: frozenset = frozenset()


@dataclass(frozen=True)
class Value:
    risky: frozenset = NONE    # uses this value isn't safe for; empty = constant or cleaned
    sources: frozenset = NONE  # REQUEST and/or LLM
    built: bool = False        # text assembled from pieces, at least one of them not constant
    text: str = ""             # the literal text in it, used to recognise SQL
    names: frozenset = NONE    # names of the non-constant pieces, for messages and prompt checks
    line: int = 0              # where it was built, or where the untrusted data came in
    items: tuple | None = None  # for list/tuple literals: the value of each element
    resolved: bool = False     # a path passed through resolve()/realpath()
    composed: bool = False     # psycopg sql.SQL(...), whose .format() and .join() quote what they insert

    def is_risky(self, use: str) -> bool:
        return use in self.risky

    def tainted(self, source: str, use: str) -> bool:
        return source in self.sources and use in self.risky


CONST = Value()
UNKNOWN = Value(risky=USES)


def merge(*values: Value) -> Value:
    """Any of these could be the value (if/else, loops, list elements)."""
    if not values:
        return CONST
    if len(values) == 1:
        return values[0]
    first = next((v for v in values if v.sources), None) or next((v for v in values if v.built), values[0])
    return Value(
        risky=frozenset().union(*(v.risky for v in values)),
        sources=frozenset().union(*(v.sources for v in values)),
        built=any(v.built for v in values),
        text=" ".join(dict.fromkeys(v.text for v in values if v.text))[:2000],
        names=frozenset().union(*(v.names for v in values)),
        line=first.line,
        items=values[0].items if all(v.items == values[0].items for v in values) else None,
        resolved=all(v.resolved for v in values),
        composed=all(v.composed for v in values),
    )


_HOST_FIXED = re.compile(r"^\w+://[^/?#]+[/?#]")
_SCHEME_ONLY = re.compile(r"^(?:\w+:)?//[^/?#]*$")


def concat(parts: list[Value], line: int) -> Value:
    """These pieces are joined into one string, in order."""
    out = merge(*parts) if parts else CONST
    dynamic = [p for p in parts if p.risky]
    if not dynamic:
        return Value(text="".join(p.text for p in parts)[:2000])

    # A URL is only dangerous if the untrusted piece can choose the host.
    prefix = ""
    for p in parts:
        if p.risky:
            break
        prefix += p.text
    risky = out.risky
    leading_piece_decides = not prefix or _SCHEME_ONLY.match(prefix)
    if _HOST_FIXED.match(prefix) or not leading_piece_decides or "url" not in dynamic[0].risky \
            or not dynamic[0].sources:
        risky = risky - {"url"}
    return replace(out, risky=risky, built=True, text="".join(p.text for p in parts)[:2000],
                   line=out.line if out.sources and out.line else line, items=None, resolved=False)


# ------------------------------------------------------------------ vocabulary

# x.<attr> on something called "request"
REQUEST_ATTRS = {"args", "form", "files", "values", "json", "data", "GET", "POST", "FILES", "COOKIES", "cookies",
                 "headers", "query_params", "path_params", "query_string", "get_json", "get_data", "body", "stream"}
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket"}
SAFE_ANNOTATIONS = {"int", "float", "bool", "UUID", "date", "datetime", "Request", "Response", "Session",
                    "AsyncSession", "BackgroundTasks", "WebSocket", "HttpRequest"}

# Calls that return model output, matched on the end of the dotted name.
LLM_CALLS = re.compile(
    r"(?:^|\.)(?:chat\.completions\.(?:create|parse)|completions\.create|messages\.create|responses\.(?:create|parse)|"
    r"ChatCompletion\.a?create|Completion\.a?create|(?:models|model)\.generate_content(?:_async)?|"
    r"ollama\.(?:chat|generate)|litellm\.a?completion|chat\.send_message|InferenceClient\.\w+)$")
LLM_INVOKE = re.compile(r"(?:^|[._])(?:llm|chat_?model|model|chain|agent|gpt|claude|openai|anthropic)\w*"
                        r"\.(?:a?invoke|a?predict|a?complete|a?chat|a?prompt|generate_content)$", re.I)
LLM_NAMES = re.compile(r"^(?:(?:llm|gpt|claude|model|ai|completion|generated|assistant)_(?:\w+_)?"
                       r"(?:output|response|result|code|text|reply|answer|command|cmd|script|sql|query)|"
                       r"completions?|chat_completion)$", re.I)
KEEPS_LLM_TEXT = re.compile(r"(?:extract|parse|strip|get|clean|find|pull)\w*(?:code|block|markdown|fence|command|"
                            r"text|content|sql|script|json)", re.I)

# Calls whose result can't carry an attack, whatever went in.
HARMLESS_CALLS = {"int", "float", "bool", "len", "ord", "abs", "round", "hash", "id", "range", "isinstance",
                  "uuid4", "uuid1", "UUID", "token_hex", "token_urlsafe", "time", "perf_counter", "getpid",
                  "hexdigest", "Decimal", "sum", "count", "fileno"}
# Calls that make text safe for particular uses.
CLEANERS = [
    (re.compile(r"(?:^|\.)shlex\.(?:quote|join)$|(?:^|\.)pipes\.quote$|(?:^|\.)list2cmdline$"), {"shell"}),
    (re.compile(r"quote_?(?:name|ident|identifier|table|literal|column)|(?:^|[._])(?:qn|identifier|literal|"
                r"escape_(?:sqlite|identifier|string|sql|name))$",
                re.I), {"sql"}),
    (re.compile(r"(?:^|\.)(?:secure_filename|safe_join|basename|get_valid_filename)$"), {"path"}),
    (re.compile(r"(?:^|[._])(?:sanitize|sanitise|allow_?list|whitelist)\w*$|"
                r"(?:^|\.)(?:validate|check|assert|ensure)_\w*(?:url|path|host|name|command|sql|input)\w*$", re.I), USES),
    (re.compile(r"(?:^|\.)literal_eval$"), {"code"}),
]
# Calls that hand their input on in some form.
PASS_THROUGH = re.compile(
    r"^(?:str|repr|bytes|bytearray|list|tuple|set|sorted|reversed|dict|iter|next|format|zip|enumerate|max|min|"
    r"(?:.+\.)?(?:Path|PurePath|PosixPath|join|unquote|unquote_plus|quote|quote_plus|dedent|loads|load_json|"
    r"b64decode|urlsafe_b64decode|b16decode|unhexlify|fsdecode|fspath|expanduser|expandvars|normpath|abspath|"
    r"realpath|urljoin|text|force_str|escape|cast|deepcopy|copy|StringIO|BytesIO|compile))$")
RESOLVERS = {"resolve", "realpath", "abspath", "normpath"}

SQL_TEXT = re.compile(
    r"^\W*(?:select|insert|update|delete|create|drop|alter|replace|with|pragma|truncate|grant|revoke|merge|exec|call|"
    r"attach|vacuum|explain|show|use|set|copy|analyze|comment|lock|refresh|begin|describe)\b\s*(?:$|[\s*(\[\"'`])|"
    r"\b(?:SELECT|INSERT INTO|DELETE FROM|WHERE|FROM|VALUES|ORDER BY|DROP|ALTER TABLE)\b", re.I)
SQL_RECEIVER = re.compile(r"(?:^|[._])(?:db|cur|curs|cursor|conn|connection|con|sqlite|engine|database|sql|pg|mysql|"
                          r"psql|session|tx|transaction)\d*$", re.I)
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"}

SUBPROCESS = {f"subprocess.{n}" for n in ("run", "call", "check_call", "check_output", "Popen")}
SHELL_STRINGS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                 "commands.getoutput", "popen2.popen3"}
PICKLES = {f"{m}.{f}" for m in ("pickle", "cPickle", "_pickle", "dill", "joblib", "cloudpickle")
           for f in ("load", "loads")} | {"pickle.Unpickler", "pandas.read_pickle", "pd.read_pickle"}
PSYCOPG_SQL = {f"{m}.sql.{f}" for m in ("psycopg", "psycopg2") for f in ("SQL", "Identifier", "Literal",
                                                                             "Placeholder")}
YAML_LOADS = {"yaml.load", "yaml.load_all"}
YAML_UNSAFE = {"yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all"}
FILE_CALLS = {"open", "io.open", "codecs.open", "aiofiles.open", "os.remove", "os.unlink", "os.rmdir",
              "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move", "send_file", "flask.send_file",
              "FileResponse", "fastapi.responses.FileResponse", "starlette.responses.FileResponse",
              "django.http.FileResponse"}
FILE_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink"}
HTTP_MODULES = {"requests", "httpx", "aiohttp", "urllib3", "urllib", "boto3", "botocore", "grequests", "niquests",
                "curl_cffi", "hvac", "requests_html"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "urlopen",
              "urlretrieve", "ws_connect", "send"}
HTTP_CLIENTS = {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient",
                "aiohttp.ClientSession", "urllib3.PoolManager"}
TLS_CALL_NAME = re.compile(r"(?:client|session|connect|connection|request|resource|poolmanager|http\w*|api)$", re.I)

WEB_SERVER = re.compile(r"(?:^|[._])(?:app|application|server|socketio|uvicorn|flask|web|api)$", re.I)

PROMPT_NAME = re.compile(r"(?:^|_)system_?(?:prompt|message|instructions?)$", re.I)
USERISH = re.compile(r"(?:^|[._])(?:user|request|input|query|body)(?:$|[._])", re.I)


@dataclass
class Hit:
    rule_id: str
    line: int
    column: int
    message: str = ""
    source_line: int = 0


def dotted(node: ast.AST) -> str:
    """``a.b.c`` for a chain of names, looking through calls and [...]; "" for anything else."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            return ".".join(reversed(parts))
        elif isinstance(node, (ast.Subscript, ast.Await)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return ".".join(["?", *reversed(parts)]) if parts else ""


def _is_shouting(name: str) -> bool:
    """TABLE_NAME: a constant by Python convention."""
    return len(name) > 1 and name.upper() == name and any(c.isalpha() for c in name)


def _const(node: ast.AST | None) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _leaves(body: list[ast.stmt]) -> bool:
    """Does this block always leave (so code after the ``if`` only runs when the test was false)?"""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        return dotted(last.value.func).rsplit(".", 1)[-1] in ("abort", "exit", "_exit", "quit")
    return isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break))


# ------------------------------------------------------------------ analysis

class Module:
    """Facts about the whole file, plus the list of hits."""

    def __init__(self, tree: ast.Module):
        self.imports: dict[str, str] = {}
        self.defined: set[str] = set()
        self.safe_loaders: set[str] = set()
        self.hits: dict[tuple[str, int], Hit] = {}
        self.prose: set[int] = set()  # lines inside docstrings
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    module = "." * node.level + (node.module or "")
                    self.imports[a.asname or a.name] = f"{module}.{a.name}"
            elif isinstance(node, ast.ClassDef):
                if any("Safe" in dotted(b) or "BaseLoader" in dotted(b) for b in node.bases):
                    self.safe_loaders.add(node.name)
            elif isinstance(node, ast.Expr) and isinstance(_const(node.value), str):
                self.prose.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.defined.add(node.name)
        Flow(self, {}).run(tree.body)

    def report(self, rule_id: str, node: ast.AST, message: str = "", source_line: int = 0) -> None:
        line, col = node.lineno, node.col_offset + 1
        # A chained call spanning lines is reported where the method name is, as a reader would expect.
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.end_lineno != line:
                line, col = node.func.end_lineno, 1
        self.hits.setdefault((rule_id, line), Hit(rule_id, line, col, message, source_line))


class Flow:
    """Walks one scope (module or function), tracking what each variable holds."""

    def __init__(self, module: Module, env: dict[str, Value], clients: set[str] | None = None):
        self.m = module
        self.env = env
        self.clients = set(clients or ())  # variables holding an HTTP client
        self.loop_depth = 0

    # ---- names

    def path(self, node: ast.AST) -> str:
        """Dotted name with import aliases undone: ``from os import system as s; s`` -> ``os.system``."""
        name = dotted(node)
        root, _, rest = name.partition(".")
        if root in self.env or (root in self.m.defined and root not in self.m.imports):
            return "<local>." + name  # a local variable that happens to share a module's name
        full = self.m.imports.get(root, root)
        return f"{full}.{rest}" if rest else full

    # ---- statements

    def run(self, body: Iterable[ast.stmt]) -> None:
        later = []
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in stmt.decorator_list:
                    self.value(d)
                self.env.pop(stmt.name, None)
                later.append(stmt)
            else:
                self.stmt(stmt)
        for fn in later:  # after the rest, so functions see every module-level variable
            self.function(fn)

    def function(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        env = dict(self.env)
        routed = self._is_route(fn)
        a = fn.args
        positional = a.posonlyargs + a.args
        defaults: dict[str, ast.AST | None] = dict(zip([p.arg for p in positional[len(positional) - len(a.defaults):]],
                                                       a.defaults))
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults)})
        for d in [*a.defaults, *a.kw_defaults]:
            if d is not None:
                self.value(d)
        for p in positional + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
            env[p.arg] = self._parameter(p, routed, defaults.get(p.arg))
        Flow(self.m, env, self.clients).run(fn.body)

    @staticmethod
    def _is_route(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        """@app.get("/items/{id}") and friends: the parameters come from the visitor."""
        for d in fn.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_DECORATORS:
                first = _const(d.args[0]) if d.args else None
                if isinstance(first, str) and (first == "" or first.startswith("/")):
                    return True
        return False

    @staticmethod
    def _parameter(p: ast.arg, routed: bool, default: ast.AST | None) -> Value:
        base = Value(risky=USES, names=frozenset({p.arg}), line=p.lineno)
        if LLM_NAMES.match(p.arg):
            return replace(base, sources=frozenset({LLM}))
        if routed and p.arg not in ("self", "cls", "request", "req"):
            kind = dotted(p.annotation).rsplit(".", 1)[-1] if p.annotation is not None else ""
            injected = isinstance(default, ast.Call) and dotted(default.func).endswith(("Depends", "Security"))
            if kind == "Annotated" and p.annotation is not None:
                injected = injected or "Depends" in ast.dump(p.annotation)
            if kind in SAFE_ANNOTATIONS and kind in {"int", "float", "bool", "UUID", "date", "datetime"}:
                return CONST
            if not injected and kind not in SAFE_ANNOTATIONS:
                return replace(base, sources=frozenset({REQUEST}))
        return base

    def stmt(self, s: ast.stmt) -> None:
        if isinstance(s, ast.Assign):
            v = self.value(s.value)
            for t in s.targets:
                self.assign(t, v, s.value, s)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign(s.target, self.value(s.value), s.value, s)
        elif isinstance(s, ast.AugAssign):
            v = self.value(s.value)
            if isinstance(s.op, ast.Add):
                self.assign(s.target, concat([self.value(s.target), v], s.lineno), None, s)
        elif isinstance(s, ast.If):
            self.branch(s)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            it = self.value(s.iter)
            before = dict(self.env)
            self.bind(s.target, replace(it, items=None))
            self.loop(s.body)
            self.join(before)
            self.run(s.orelse)
        elif isinstance(s, ast.While):
            before = dict(self.env)
            self.value(s.test)
            self.loop(s.body)
            self.join(before)
            self.run(s.orelse)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self.value(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, v, item.context_expr, s)
            self.run(s.body)
        elif isinstance(s, ast.Try) or type(s).__name__ == "TryStar":
            before = dict(self.env)
            self.run(s.body)
            after = self.env
            self.run(s.orelse)
            ends = [self.env]
            for h in s.handlers:
                self.env = {**before, **after}
                if h.name:
                    self.env[h.name] = UNKNOWN
                self.run(h.body)
                if not _leaves(h.body):
                    ends.append(self.env)
            self.env = ends[0]
            for e in ends[1:]:
                self.join(e)
            self.run(s.finalbody)
        elif isinstance(s, ast.Match):
            self.value(s.subject)
            before = dict(self.env)
            ends = [before]
            for case in s.cases:
                self.env = dict(before)
                for n in ast.walk(case.pattern):
                    if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                        self.env[n.name] = self.value(s.subject)
                if case.guard is not None:
                    self.value(case.guard)
                self.run(case.body)
                ends.append(self.env)
            self.env = dict(before)
            for e in ends[1:]:
                self.join(e)
        elif isinstance(s, ast.ClassDef):
            for d in [*s.decorator_list, *s.bases]:
                self.value(d)
            Flow(self.m, dict(self.env), self.clients).run(s.body)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.function(s)
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                self.env.pop(dotted(t), None)
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.value(child)

    def loop(self, body: list[ast.stmt]) -> None:
        """Run a loop body, and once more if it changed something, so a value
        built up on one turn is seen at the start of the next."""
        start = dict(self.env)
        self.run(body)
        if self.loop_depth < 2 and any(self.env.get(k) != v for k, v in start.items()):
            self.loop_depth += 1
            self.join(start)
            self.run(body)
            self.loop_depth -= 1

    def join(self, other: dict[str, Value]) -> None:
        for name, v in other.items():
            mine = self.env.get(name)
            self.env[name] = v if mine is None else (mine if mine == v else merge(mine, v))

    def branch(self, s: ast.If) -> None:
        self.value(s.test)
        yes, no = self._checked(s.test)
        before = self.env
        self.env = {**before, **yes}
        self.run(s.body)
        after_body = self.env
        self.env = {**before, **no}
        self.run(s.orelse)
        if _leaves(s.body):
            pass                        # only the else path carries on
        elif s.orelse and _leaves(s.orelse):
            self.env = after_body
        else:
            self.join(after_body)

    def _checked(self, test: ast.expr) -> tuple[dict[str, Value], dict[str, Value]]:
        """What an ``if`` test proves about variables: (when true, when false).

        ``if name not in ALLOWED: abort()`` leaves ``name`` safe afterwards.
        """
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            yes, no = self._checked(test.operand)
            return no, yes
        if isinstance(test, ast.BoolOp):
            sides = [self._checked(t) for t in test.values]
            pick = 0 if isinstance(test.op, ast.And) else 1
            proved: dict[str, Value] = {}
            for side in sides:
                proved.update(side[pick])
            return (proved, {}) if pick == 0 else ({}, proved)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            name, op, right = dotted(test.left), test.ops[0], self.value(test.comparators[0])
            plain = isinstance(test.left, (ast.Name, ast.Attribute)) and name in self.env
            if plain and not right.sources:
                if isinstance(op, (ast.In, ast.NotIn)):
                    ok = {name: CONST}
                    return (ok, {}) if isinstance(op, ast.In) else ({}, ok)
                if isinstance(op, (ast.Eq, ast.NotEq)) and not right.risky:
                    ok = {name: CONST}
                    return (ok, {}) if isinstance(op, ast.Eq) else ({}, ok)
        # Path containment: p.is_relative_to(BASE), or p.startswith(BASE) once p is resolved.
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            name = dotted(test.func.value)
            v = self.env.get(name)
            if v is not None and v.resolved and test.func.attr in ("is_relative_to", "startswith"):
                return {name: replace(v, risky=v.risky - {"path"})}, {}
        return {}, {}

    # ---- assignment

    def bind(self, target: ast.expr, v: Value) -> None:
        if isinstance(target, ast.Starred):
            target = target.value
        if isinstance(target, (ast.Tuple, ast.List)):
            same_shape = v.items is not None and len(v.items) == len(target.elts)
            for i, t in enumerate(target.elts):
                self.bind(t, v.items[i] if same_shape else replace(v, items=None))
        elif isinstance(target, (ast.Name, ast.Attribute)):
            name = dotted(target)
            if name and not name.startswith("?"):
                self.env[name] = v
        elif isinstance(target, ast.Subscript):  # d["k"] = v: the container now also holds v
            name = dotted(target.value)
            if name in self.env:
                self.env[name] = merge(self.env[name], replace(v, items=None))

    def assign(self, target: ast.expr, v: Value, expr: ast.AST | None, stmt: ast.stmt) -> None:
        self.bind(target, v)
        name = dotted(target)
        last = name.rsplit(".", 1)[-1]
        if isinstance(target, (ast.Name, ast.Attribute)):
            inner = expr.value if isinstance(expr, ast.Await) else expr
            if isinstance(inner, ast.Call) and self.path(inner.func) in HTTP_CLIENTS:
                self.clients.add(name)
            else:
                self.clients.discard(name)
            if PROMPT_NAME.search(last):
                self.prompt(v, stmt)
            literal = _const(expr)
            if last == "DEBUG" and literal is True:
                self.m.report("VIBE017", stmt)
            if isinstance(target, ast.Attribute) and literal is False and last in ("verify", "check_hostname"):
                self.m.report("VIBE016", stmt)
            if last == "verify_mode" and expr is not None and self.path(expr).endswith("CERT_NONE"):
                self.m.report("VIBE016", stmt)

    # ---- expressions

    def value(self, e: ast.AST | None) -> Value:
        if e is None:
            return CONST
        if isinstance(e, ast.Constant):
            return Value(text=e.value) if isinstance(e.value, str) else CONST
        method = getattr(self, "_" + type(e).__name__, None)
        if method is not None:
            return method(e)
        # Anything unusual: look inside for sinks, and assume nothing about the result.
        for child in ast.iter_child_nodes(e):
            if isinstance(child, ast.expr):
                self.value(child)
        return UNKNOWN

    def _Name(self, e: ast.Name) -> Value:
        v = self.env.get(e.id)
        if v is not None:
            if _is_shouting(e.id) and not v.sources and not v.built:
                return Value(text=v.text)
            return v
        if _is_shouting(e.id) or e.id in ("__file__", "__name__"):
            return CONST
        sources = frozenset({LLM}) if LLM_NAMES.match(e.id) and e.id not in self.m.imports else NONE
        return Value(risky=USES, sources=sources, names=frozenset({e.id}), line=e.lineno)

    def _Attribute(self, e: ast.Attribute) -> Value:
        name = dotted(e)
        if name in self.env and not isinstance(e.value, (ast.Call, ast.Subscript)):
            return self.env[name]
        base = self.value(e.value)
        if self.path(e).endswith("ssl._create_unverified_context"):
            self.m.report("VIBE016", e)
        owner = dotted(e.value).rsplit(".", 1)[-1]
        if e.attr in REQUEST_ATTRS and owner in ("request", "req") and not isinstance(e.value, ast.Call):
            return Value(risky=USES, sources=frozenset({REQUEST}), names=frozenset({f"request.{e.attr}"}),
                         line=e.lineno)
        if _is_shouting(e.attr) and not base.sources:
            return CONST
        if e.attr == "choices" and not base.sources:
            return Value(risky=USES, sources=frozenset({LLM}), names=frozenset({name}), line=e.lineno)
        if not base.risky:
            return CONST
        return replace(base, names=frozenset({name or e.attr}), items=None, built=False, text="",
                       resolved=False)

    def _Subscript(self, e: ast.Subscript) -> Value:
        self.value(e.slice)
        base = self.value(e.value)
        i = _const(e.slice)
        if base.items is not None and isinstance(i, int) and -len(base.items) <= i < len(base.items):
            return base.items[i]
        return replace(base, items=None)

    def _Slice(self, e: ast.Slice) -> Value:
        for part in (e.lower, e.upper, e.step):
            self.value(part)
        return CONST

    def _JoinedStr(self, e: ast.JoinedStr) -> Value:
        return concat([self.value(p) for p in e.values], e.lineno)

    def _FormattedValue(self, e: ast.FormattedValue) -> Value:
        v = self.value(e.value)
        spec = _const(e.format_spec.values[0]) if e.format_spec is not None and e.format_spec.values else None
        if isinstance(spec, str) and spec[-1:] in "dfxXobeEgG%" and spec:
            return CONST  # {n:02d} only accepts numbers
        return v

    def _BinOp(self, e: ast.BinOp) -> Value:
        left, right = self.value(e.left), self.value(e.right)
        if isinstance(e.op, ast.Add):
            v = concat([left, right], e.lineno)
            if left.items is not None and right.items is not None:
                return replace(merge(left, right), items=left.items + right.items)
            textual = left.text or right.text or left.built or right.built
            return v if textual or left.sources or right.sources else replace(v, built=False)
        if isinstance(e.op, ast.Mod) and (left.text or left.built):
            args = list(right.items) if right.items is not None else [right]
            return concat([left, *args], e.lineno)
        if isinstance(e.op, ast.Div):  # Path / "name"
            return merge(left, right)
        if isinstance(e.op, ast.Mult) and (not left.risky or not right.risky):  # ",?" * len(ids)
            return left if left.text else right if right.text else CONST
        return merge(left, right) if left.sources or right.sources else UNKNOWN

    def _BoolOp(self, e: ast.BoolOp) -> Value:
        return merge(*(self.value(v) for v in e.values))

    def _IfExp(self, e: ast.IfExp) -> Value:
        self.value(e.test)
        yes, no = self._checked(e.test)
        saved = self.env
        self.env = {**saved, **yes}
        a = self.value(e.body)
        self.env = {**saved, **no}
        b = self.value(e.orelse)
        self.env = saved
        return merge(a, b)

    def _Compare(self, e: ast.Compare) -> Value:
        for x in [e.left, *e.comparators]:
            self.value(x)
        return CONST

    def _UnaryOp(self, e: ast.UnaryOp) -> Value:
        v = self.value(e.operand)
        return CONST if isinstance(e.op, ast.Not) else v

    def _Await(self, e: ast.Await) -> Value:
        return self.value(e.value)

    def _Starred(self, e: ast.Starred) -> Value:
        return replace(self.value(e.value), items=None)

    def _NamedExpr(self, e: ast.NamedExpr) -> Value:
        v = self.value(e.value)
        self.bind(e.target, v)
        return v

    def _Lambda(self, e: ast.Lambda) -> Value:
        inner = Flow(self.m, {**self.env, **{p.arg: Value(risky=USES, names=frozenset({p.arg}))
                                             for p in e.args.posonlyargs + e.args.args + e.args.kwonlyargs}},
                     self.clients)
        inner.value(e.body)
        return UNKNOWN

    def _sequence(self, e: ast.List | ast.Tuple | ast.Set) -> Value:
        items = tuple(self.value(x) for x in e.elts)
        starred = any(isinstance(x, ast.Starred) for x in e.elts)
        return replace(merge(*items), items=None if starred else items)

    _List = _Tuple = _Set = _sequence

    def _Dict(self, e: ast.Dict) -> Value:
        values = [self.value(v) for v in e.values]
        for k in e.keys:
            self.value(k)
        pairs = {_const(k): (v, node) for k, v, node in zip(e.keys, values, e.values) if k is not None}
        role = pairs.get("role")
        if role and _const(role[1]) in ("system", "developer") and "content" in pairs:
            self.prompt(pairs["content"][0], pairs["content"][1])
        return replace(merge(*values), items=None)

    def _comprehension(self, e: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp) -> Value:
        saved = dict(self.env)
        for g in e.generators:
            self.bind(g.target, replace(self.value(g.iter), items=None))
            for cond in g.ifs:
                self.value(cond)
                self.env.update(self._checked(cond)[0])
        if isinstance(e, ast.DictComp):
            v = merge(self.value(e.key), self.value(e.value))
        else:
            v = self.value(e.elt)
        self.env = saved
        return replace(v, items=None)

    _ListComp = _SetComp = _GeneratorExp = _DictComp = _comprehension

    # ---- calls

    def _Call(self, e: ast.Call) -> Value:
        path = self.path(e.func)
        last = path.rsplit(".", 1)[-1]
        receiver = self.value(e.func.value) if isinstance(e.func, ast.Attribute) else None
        if path == "ssl._create_unverified_context":
            self.m.report("VIBE016", e)
        args = [self.value(a) for a in e.args]
        kwargs = {k.arg: self.value(k.value) for k in e.keywords}
        self.sinks(e, path, last, receiver, args, kwargs)
        return self.result(e, path, last, receiver, args, kwargs)

    def result(self, e: ast.Call, path: str, last: str, receiver: Value | None,
               args: list[Value], kwargs: dict) -> Value:
        """What does this call return?"""
        inputs = [*args, *kwargs.values()]
        if last in HARMLESS_CALLS:
            return CONST
        spelled = dotted(e.func)
        if path in PSYCOPG_SQL or (receiver is not None and receiver.composed and last in ("format", "join")):
            return Value(risky=USES - {"sql"}, composed=True)
        for pattern, uses in CLEANERS:
            if pattern.search(path) or pattern.search(spelled):
                v = merge(*inputs, *([receiver] if receiver is not None and receiver.sources else []))
                return replace(v, risky=(v.risky or USES) - uses, built=v.built and "sql" not in uses, items=None)
        if LLM_CALLS.search(path) or LLM_CALLS.search(spelled) or LLM_INVOKE.search(spelled):
            return Value(risky=USES, sources=frozenset({LLM}), names=frozenset({spelled}), line=e.lineno)
        if KEEPS_LLM_TEXT.search(last) and any(LLM in v.sources for v in inputs):
            return replace(merge(*inputs), items=None, built=False)

        if receiver is not None and isinstance(e.func, ast.Attribute):
            if last == "format" and (receiver.text or receiver.built):
                return concat([receiver, *inputs], e.lineno)
            if last == "join" and path not in ("os.path.join", "posixpath.join", "ntpath.join"):
                if not receiver.risky:  # ", ".join(parts)
                    v = concat([*args], e.lineno)
                    return replace(v, text=(receiver.text + v.text)[:2000] if v.text else "")
            if last in ("append", "extend", "add", "insert", "update"):
                name = dotted(e.func.value)
                if name in self.env:
                    self.env[name] = replace(merge(self.env[name], *inputs), items=None)
                return CONST
            if last in RESOLVERS:
                return replace(receiver, resolved=True, items=None) if path not in PATH_FUNCS \
                    else replace(merge(*args), resolved=True, items=None)
            if last in ("get", "getlist", "pop", "setdefault") and not receiver.sources and not receiver.risky:
                return merge(*args[1:]) if len(args) > 1 else CONST  # lookup in a constant table
            if not path.startswith("<local>") and PASS_THROUGH.match(path):
                return replace(merge(*inputs), items=None)
            if receiver.sources or not receiver.risky or receiver.text or receiver.built:
                # A method of the value itself: .strip(), .read(), .replace(a, b)...
                return replace(merge(receiver, *(v for v in inputs if v.risky)), items=None)
            return Value(risky=USES, names=frozenset({spelled}), line=e.lineno)
        if PASS_THROUGH.match(path):
            v = merge(*inputs)
            return replace(v, items=v.items if last in ("list", "tuple") else None)
        return Value(risky=USES, names=frozenset({spelled}), line=e.lineno)

    # ---- sinks

    def _say(self, v: Value, source: str | None, use: str, line: int) -> tuple[str, int]:
        if source and source in v.sources:
            where = f" (line {v.line})" if v.line and v.line != line else ""
            return f"{SOURCE_LABEL[source]}{where} is used {use}", v.line if where else 0
        if v.built and v.line and v.line != line:
            return f"Text built on line {v.line} is used {use}", v.line
        return "", 0

    def hit(self, rule: str, node: ast.AST, v: Value, use: str, source: str | None = None) -> None:
        message, at = self._say(v, source or (REQUEST if REQUEST in v.sources else None), use, node.lineno)
        self.m.report(rule, node, message, at)

    def sinks(self, e: ast.Call, path: str, last: str, receiver: Value | None,
              args: list[Value], kwargs: dict) -> None:
        first = args[0] if args else CONST
        kw_nodes = {k.arg: k for k in e.keywords if k.arg}

        # Code execution
        if path in ("eval", "exec", "builtins.eval", "builtins.exec") and args:
            if first.tainted(LLM, "code"):
                self.hit("VIBE001", e, first, f"in {last}()", LLM)
            elif first.is_risky("code"):
                self.hit("VIBE010", e, first, f"in {last}()")

        # Shell commands
        if path in SUBPROCESS or path == "asyncio.create_subprocess_shell":
            self._subprocess(e, path, args, kwargs, kw_nodes)
        elif path in SHELL_STRINGS:
            if first.tainted(LLM, "shell"):
                self.hit("VIBE003", e, first, "as a shell command", LLM)
            elif first.is_risky("shell") and (first.built or first.sources):
                self.hit("VIBE012", e, first, "as a shell command")

        # SQL
        if receiver is not None and last in ("execute", "executemany", "executescript", "raw") or \
                path in ("sqlalchemy.text", "sqlalchemy.sql.text"):
            sql = args[0] if args else kwargs.get("query", kwargs.get("sql", CONST))
            looks_sql = SQL_TEXT.search(sql.text) or SQL_RECEIVER.search(dotted(e.func.value)
                                                                         if isinstance(e.func, ast.Attribute) else "")
            wrapped = last == "text"  # text(...) is normally inside execute(...): report it there
            if sql.is_risky("sql") and (sql.built or REQUEST in sql.sources) and looks_sql and not wrapped:
                self.hit("VIBE013", e, sql, "as a SQL statement")

        # Deserialisation
        if path in PICKLES and (first.risky or not args) and not self._round_trip(e):
            self.m.report("VIBE014", e)
        if path in YAML_UNSAFE or (path in YAML_LOADS and not self._safe_yaml(e, kw_nodes)):
            self.m.report("VIBE015", e)

        # Settings passed as keywords
        for name in ("verify", "verify_ssl", "cert_reqs", "check_hostname", "ssl"):
            if name in kw_nodes:
                self._tls_keyword(name, kw_nodes[name], path, last)
        if last == "run" and "debug" in kw_nodes and _const(kw_nodes["debug"].value) is True:
            owner = dotted(e.func.value) if isinstance(e.func, ast.Attribute) else ""
            if not args or WEB_SERVER.search(owner):  # not asyncio.run(main(), debug=True) or suite.run(result, ...)
                self.m.report("VIBE017", kw_nodes["debug"].value)
        if "DEBUG" in kw_nodes and _const(kw_nodes["DEBUG"].value) is True and last in ("update", "configure"):
            self.m.report("VIBE017", kw_nodes["DEBUG"].value)

        # Files and outbound requests chosen by the visitor
        if path in FILE_CALLS and first.tainted(REQUEST, "path"):
            self.hit("VIBE018", e, first, "as a file path")
        elif last in FILE_METHODS and receiver is not None and receiver.tainted(REQUEST, "path") \
                and self._is_path(e.func.value):
            self.hit("VIBE018", e, receiver, "as a file path")
        if last in HTTP_VERBS and self._is_http(e, path):
            position = 1 if last in ("request", "stream") else 0
            url = kwargs.get("url", args[position] if len(args) > position else CONST)
            if url.tainted(REQUEST, "url"):
                self.hit("VIBE019", e, url, "as the address of an outbound request")

        # Prompts
        for name in ("system", "system_prompt", "system_instruction", "system_message"):
            if name in kwargs:
                self.prompt(kwargs[name], kw_nodes[name].value)
        if last in ("SystemMessage", "SystemMessagePromptTemplate"):
            self.prompt(kwargs.get("content", first), e)

    def _subprocess(self, e: ast.Call, path: str, args: list[Value], kwargs: dict, kw_nodes: dict) -> None:
        cmd = args[0] if args else kwargs.get("args", CONST)
        shell = path == "asyncio.create_subprocess_shell" or \
            ("shell" in kw_nodes and _const(kw_nodes["shell"].value) is True)
        run_by_shell = cmd
        if cmd.items is not None and not shell:
            # A list is safe unless model output picks the program or is code for an interpreter.
            node = e.args[0] if e.args else kw_nodes["args"].value
            texts = [_const(x) for x in getattr(node, "elts", [])]
            after_c = [v for flag, v in zip(texts, cmd.items[1:]) if flag in ("-c", "/c", "-e", "-Command")]
            run_by_shell = merge(*cmd.items[:1], *after_c)
            if after_c and texts and isinstance(texts[0], str) and texts[0].rsplit("/", 1)[-1] in SHELLS:
                script = merge(*after_c)
                if script.is_risky("shell") and (script.built or REQUEST in script.sources) and LLM not in script.sources:
                    self.hit("VIBE011", e, script, "as a shell command")
        if run_by_shell.tainted(LLM, "shell"):
            self.hit("VIBE003", e, run_by_shell, "as a command", LLM)
        if shell and cmd.is_risky("shell"):
            node = kw_nodes["shell"].value if "shell" in kw_nodes else e
            self.hit("VIBE011", node, cmd, "with shell=True")

    def _round_trip(self, e: ast.Call) -> bool:
        """pickle.loads(pickle.dumps(x)) only ever reads its own output."""
        inner = e.args[0] if e.args else None
        return isinstance(inner, ast.Call) and self.path(inner.func).endswith(".dumps")

    def _safe_yaml(self, e: ast.Call, kw_nodes: dict) -> bool:
        if None in {k.arg for k in e.keywords}:
            return True  # **options: can't tell, so don't guess
        node = kw_nodes["Loader"].value if "Loader" in kw_nodes else e.args[1] if len(e.args) > 1 else None
        if node is None:
            return False
        name = dotted(node)
        return bool(re.search(r"Safe|BaseLoader", self.path(node) + name)) or name in self.m.safe_loaders \
            or not re.search(r"Loader$", name)  # a variable or custom class: can't tell

    def _tls_keyword(self, name: str, kw: ast.keyword, path: str, last: str) -> None:
        off = _const(kw.value) is False
        root = path.removeprefix("<local>.").split(".")[0]
        web = root in HTTP_MODULES or root in self.clients
        if name == "verify" and off:
            if last == "decode" and "jwt" in path.lower():
                self.m.report("VIBE051", kw.value)
            elif web or last in HTTP_VERBS or TLS_CALL_NAME.search(last):
                self.m.report("VIBE016", kw.value)
        elif name in ("verify_ssl", "check_hostname") and off:
            self.m.report("VIBE016", kw.value)
        elif name == "ssl" and off and (root == "aiohttp" or last in HTTP_VERBS) and \
                any(i.startswith("aiohttp") for i in self.m.imports.values()):
            self.m.report("VIBE016", kw.value)
        elif name == "cert_reqs" and (_const(kw.value) == "CERT_NONE" or self.path(kw.value).endswith("CERT_NONE")):
            self.m.report("VIBE016", kw.value)

    def _is_http(self, e: ast.Call, path: str) -> bool:
        if path.split(".")[0] in HTTP_MODULES:
            return True
        return isinstance(e.func, ast.Attribute) and dotted(e.func.value) in self.clients

    def _is_path(self, node: ast.AST) -> bool:
        """Is this expression a pathlib path (as opposed to an uploaded file or other object)?"""
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, ast.Div)
        if isinstance(node, ast.Call):
            return self.path(node.func).rsplit(".", 1)[-1] == "Path" or (
                isinstance(node.func, ast.Attribute) and self._is_path(node.func.value))
        return isinstance(node, ast.Name) and bool(re.search(r"path|file(?:name)?$|target|dest", node.id, re.I))

    def prompt(self, v: Value, node: ast.AST) -> None:
        if REQUEST in v.sources or (v.built and any(USERISH.search(n) and "system" not in n.lower() for n in v.names)):
            self.hit("VIBE002", node, v, "in the system prompt")


PATH_FUNCS = {"os.path.realpath", "os.path.abspath", "os.path.normpath"}

# The rules this module takes over from the regexes for Python files it can parse.
RULE_IDS = {"VIBE001", "VIBE002", "VIBE003", "VIBE010", "VIBE011", "VIBE012", "VIBE013", "VIBE014", "VIBE015",
            "VIBE016", "VIBE017", "VIBE018", "VIBE019"}


def analyse(text: str) -> tuple[list[Hit], set[int]] | None:
    """Return (hits, docstring line numbers), or None if the file can't be parsed.

    Python 2 code, templates and half-written files don't parse; the caller
    falls back to the regex rules for those.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # odd escapes in scanned files are not our business
            tree = ast.parse(text)
        module = Module(tree)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return sorted(module.hits.values(), key=lambda h: (h.line, h.rule_id)), module.prose
