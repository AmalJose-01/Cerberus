"""Python checks on the syntax tree, following user input through local variables."""

from __future__ import annotations

import ast
import re
import warnings

from .model import Finding

SOURCES = re.compile(r"^(?:flask\.)?(?:self\.)?request\.(?:args|form|json|values|data|files|cookies|headers|GET|POST|body|query_params|"
                     r"path_params|get_json|get_data)\b|^sys\.argv\b|^input$")
CLEANERS = {"int", "float", "bool", "len", "shlex.quote", "secure_filename", "werkzeug.utils.secure_filename", "html.escape",
            "escape", "markupsafe.escape", "uuid.UUID", "UUID", "os.path.basename"}
ROUTE = re.compile(r"\.(?:route|get|post|put|patch|delete|websocket)$")
SQL = re.compile(r"(?is)^\s*(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from|drop\s|alter\s|create\s)\b")
HTTP = re.compile(r"^(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request|stream)$|^(?:urllib\.request\.)?urlopen$")


def dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, (ast.Subscript, ast.Await)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Name):
            return ".".join([node.id, *reversed(parts)])
        else:
            return ".".join(reversed(parts))


def literal_text(node: ast.AST) -> str:
    """The constant text at the start of a string expression."""
    if isinstance(node, ast.Constant):
        return str(node.value) if isinstance(node.value, str) else ""
    if isinstance(node, ast.JoinedStr):
        return "".join(str(v.value) if isinstance(v, ast.Constant) else "X" for v in node.values)
    if isinstance(node, ast.BinOp):
        return literal_text(node.left) + (literal_text(node.right) or "X")
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return literal_text(node.func.value)
    return ""


def is_dynamic(node: ast.AST) -> bool:
    """A string built at run time from something that is not a constant."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) and not isinstance(v.value, ast.Constant) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
            return False
        return bool(literal_text(node)) or is_dynamic(node.left) or is_dynamic(node.right)
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant))


def kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def is_const(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


class Scan:
    def __init__(self, path: str, text: str) -> None:
        self.path, self.lines, self.out = path, text.splitlines(), []
        self.alias: dict[str, str] = {}

    def add(self, node: ast.AST, rule: str, title: str, sev: str, fix: str, cwe: str, conf: str = "medium") -> None:
        n = getattr(node, "lineno", 1)
        line = self.lines[n - 1] if n <= len(self.lines) else ""
        self.out.append(Finding(rule, title, sev, self.path, n, line, fix, cwe, confidence=conf))

    def name(self, node: ast.AST) -> str:
        full = dotted(node)
        head, _, rest = full.partition(".")
        real = self.alias.get(head, head)
        return f"{real}.{rest}" if rest else real

    def tainted(self, node: ast.AST | None, bad: set[str]) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Call):
            name = self.name(node.func)
            if name in CLEANERS:
                return False
            if SOURCES.search(dotted(node.func)):
                return True
            return (self.tainted(node.func, bad) or any(self.tainted(a, bad) for a in node.args)
                    or any(self.tainted(k.value, bad) for k in node.keywords))
        if isinstance(node, (ast.Attribute, ast.Subscript)) and SOURCES.search(dotted(node)):
            return True
        if isinstance(node, ast.Name):
            return node.id in bad
        if isinstance(node, (ast.Lambda, ast.Compare)):
            return False
        return any(self.tainted(c, bad) for c in ast.iter_child_nodes(node))

    def function(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        bad: set[str] = set()
        if any(isinstance(d, ast.Call) and ROUTE.search(dotted(d.func)) for d in fn.decorator_list):
            args = [*fn.args.posonlyargs, *fn.args.args]
            defaults = dict(zip([a.arg for a in args][::-1], fn.args.defaults[::-1], strict=False))
            defaults |= dict(zip([a.arg for a in fn.args.kwonlyargs], fn.args.kw_defaults, strict=True))
            args += fn.args.kwonlyargs
            for a in args:
                typ = dotted(a.annotation) if a.annotation else ""
                injected = isinstance(defaults.get(a.arg), ast.Call) and dotted(defaults[a.arg]).endswith("Depends")
                if a.arg not in {"self", "request", "db", "session"} and typ not in {"int", "float", "bool", "UUID", "uuid.UUID"} and not injected:
                    bad.add(a.arg)
        self.body(fn.body, bad, {})

    def body(self, stmts: list[ast.stmt], bad: set[str], built: dict[str, ast.AST]) -> None:
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.function(s)
                continue
            if isinstance(s, ast.ClassDef):
                self.body(s.body, set(), {})
                continue
            nested = [v for f in ("body", "orelse", "finalbody") for v in [getattr(s, f, None)] if isinstance(v, list)]
            nested += [h.body for h in getattr(s, "handlers", [])] + [c.body for c in getattr(s, "cases", [])]
            inner = {id(x) for block in nested for x in block}
            stack: list[ast.AST] = [c for c in ast.iter_child_nodes(s) if id(c) not in inner
                                    and not isinstance(c, (ast.ExceptHandler, ast.match_case))]
            while stack:
                node = stack.pop()
                if isinstance(node, ast.Call):
                    self.call(node, bad, built)
                stack.extend(ast.iter_child_nodes(node))
            pairs: list[tuple[ast.AST, ast.AST]] = []
            if isinstance(s, ast.Assign):
                pairs = [(t, s.value) for t in s.targets]
                self.assign(s)
            elif isinstance(s, (ast.AnnAssign, ast.AugAssign)) and s.value:
                pairs = [(s.target, s.value)]
            elif isinstance(s, (ast.For, ast.AsyncFor)):
                pairs = [(s.target, s.iter)]
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                pairs = [(i.optional_vars, i.context_expr) for i in s.items if i.optional_vars]
            for target, value in pairs:
                dirty = self.tainted(value, bad)
                for n in ast.walk(target):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                        if dirty:
                            bad.add(n.id)
                        elif not isinstance(s, ast.AugAssign):
                            bad.discard(n.id)
                        if is_dynamic(value):
                            built[n.id] = value
                        elif not isinstance(s, ast.AugAssign):
                            built.pop(n.id, None)
            for block in nested:
                self.body(block, bad, built)

    def assign(self, s: ast.Assign) -> None:
        for t in s.targets:
            name = dotted(t)
            if name.split(".")[-1].lower() in {"token", "session_id", "otp", "reset_code", "password", "secret", "api_key"}:
                for c in ast.walk(s.value):
                    if isinstance(c, ast.Call) and self.name(c.func).startswith("random.") and "SystemRandom" not in self.name(c.func):
                        self.add(s, "weak-random", "Security value made with predictable random numbers", "high",
                                 "Use the secrets module, for example secrets.token_urlsafe(32).", "CWE-338", "high")
                        break
            if name == "DEBUG" and is_const(s.value, True) and "settings" in self.path:
                self.add(s, "debug-on", "Django debug mode is on", "medium",
                         "Read DEBUG from the environment and default it to False.", "CWE-489")

    def call(self, c: ast.Call, bad: set[str], built: dict[str, ast.AST]) -> None:
        name = self.name(c.func)
        last = name.split(".")[-1]
        arg = c.args[0] if c.args else None
        dirty = self.tainted(arg, bad)
        origin = built.get(arg.id, arg) if isinstance(arg, ast.Name) else arg
        dynamic = origin is not None and is_dynamic(origin)

        if last in {"execute", "executemany", "executescript", "raw", "text", "read_sql", "fetch", "fetchrow"} and origin is not None:
            if dynamic and SQL.search(literal_text(origin)):
                self.add(c, "sql-injection", "SQL query built by joining strings" + (" with user input" if dirty else ""),
                         "critical" if dirty else "medium", "Pass values as query parameters instead of putting them in the SQL text.",
                         "CWE-89", "high" if dirty else "low")
        if name in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"} or (
                name.startswith("subprocess.") and is_const(kw(c, "shell"), True)):
            if dirty or dynamic:
                self.add(c, "command-injection", "Shell command built from " + ("user input" if dirty else "variables"),
                         "critical" if dirty else "medium", "Run the program with a list of arguments and without a shell.",
                         "CWE-78", "high" if dirty else "low")
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and arg is not None and not isinstance(arg, ast.Constant):
            self.add(c, "code-injection", f"{last}() runs " + ("user input" if dirty else "text that is not fixed") + " as code",
                     "critical" if dirty else "medium", "Parse the data instead, for example with ast.literal_eval or json.loads.",
                     "CWE-95", "high" if dirty else "low")
        if name in {"pickle.load", "pickle.loads", "cPickle.loads", "dill.loads", "marshal.loads", "jsonpickle.decode"}:
            self.add(c, "unsafe-deserialization", f"{name}() can run code hidden in the data", "critical" if dirty else "medium",
                     "Use JSON for data that could come from outside.", "CWE-502", "high" if dirty else "low")
        if name in {"yaml.load", "yaml.load_all"}:
            loader = kw(c, "Loader") or (c.args[1] if len(c.args) > 1 else None)
            if loader is None or "Safe" not in dotted(loader):
                self.add(c, "unsafe-yaml", "yaml.load() can create arbitrary objects", "high", "Use yaml.safe_load().", "CWE-502", "high")
        if HTTP.search(name):
            if is_const(kw(c, "verify"), False):
                self.add(c, "tls-off", "TLS certificate checking is turned off", "high",
                         "Remove verify=False; add your own CA with verify='/path/ca.pem' if you need one.", "CWE-295", "high")
            url = c.args[1] if last in {"request", "stream"} and len(c.args) > 1 else arg or kw(c, "url")
            if self.tainted(url, bad):
                self.add(c, "ssrf", "Server fetches a URL chosen by the user", "high",
                         "Allow only known hosts, and block private and metadata addresses after resolving the name.", "CWE-918")
        if dirty and (name in {"open", "send_file", "flask.send_file", "FileResponse", "fastapi.responses.FileResponse", "os.remove", "os.unlink", "shutil.rmtree"}):
            self.add(c, "path-traversal", "File path chosen by the user", "high",
                     "Resolve the path and check that it is still inside the folder you expect.", "CWE-22")
        if last == "render_template_string" and (dirty or dynamic):
            self.add(c, "template-injection", "Template text includes " + ("user input" if dirty else "variables"),
                     "critical" if dirty else "medium", "Keep the template fixed and pass values as template variables.", "CWE-1336")
        if last in {"redirect", "RedirectResponse", "HttpResponseRedirect"} and dirty and not (
                isinstance(origin, (ast.JoinedStr, ast.BinOp)) and re.match(r"/[^/X]|https?://[^X/]+/", literal_text(origin))):
            self.add(c, "open-redirect", "Redirects to an address chosen by the user", "medium",
                     "Allow only relative paths or known hosts.", "CWE-601")
        if last in {"mark_safe", "Markup"} and dirty:
            self.add(c, "xss", "User input is marked as safe HTML", "high", "Let the template engine escape it.", "CWE-79", "high")
        if name in {"hashlib.md5", "hashlib.sha1"} and arg is not None and any(
                "passw" in (getattr(n, "id", "") + getattr(n, "attr", "")).lower() for n in ast.walk(arg)):
            self.add(c, "weak-password-hash", "Password hashed with a fast, broken hash", "high",
                     "Use argon2id, scrypt or bcrypt.", "CWE-916", "high")
        if last == "run" and is_const(kw(c, "debug"), True):
            self.add(c, "debug-on", "Web debugger is on, which allows running code remotely", "high",
                     "Turn debug off outside local development.", "CWE-489")
        if name in {"jwt.decode", "jose.jwt.decode"}:
            opts = kw(c, "options")
            unsigned = isinstance(opts, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "verify_signature" and is_const(v, False)
                                                          for k, v in zip(opts.keys, opts.values, strict=True))
            if unsigned or is_const(kw(c, "verify"), False):
                self.add(c, "jwt-unverified", "Login token is read without checking its signature", "high",
                         "Verify the signature and pass an explicit algorithms list.", "CWE-347", "high")
        if name == "tempfile.mktemp":
            self.add(c, "insecure-temp", "Temporary file name can be hijacked", "low", "Use tempfile.NamedTemporaryFile().", "CWE-377", "high")
        if last in {"add_middleware", "CORS", "CORSMiddleware"}:
            origins = kw(c, "allow_origins") or kw(c, "origins")
            creds = kw(c, "allow_credentials") or kw(c, "supports_credentials")
            if is_const(creds, True) and origins is not None and any(isinstance(n, ast.Constant) and n.value == "*" for n in ast.walk(origins)):
                self.add(c, "cors-any", "Any website can make logged-in requests", "high",
                         "List the exact origins that need access.", "CWE-942", "high")


def scan(path: str, text: str) -> list[Finding]:
    """Raises SyntaxError, ValueError or RecursionError if the file cannot be analysed."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    s = Scan(path, text)
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            s.alias.update({a.asname: a.name for a in n.names if a.asname})
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            s.alias.update({a.asname or a.name: f"{n.module}.{a.name}" for a in n.names
                            if n.module in {"os", "subprocess", "pickle", "hashlib", "random", "yaml", "jwt", "jose", "tempfile", "requests", "shlex", "marshal"}})
    s.body(tree.body, set(), {})
    return s.out
