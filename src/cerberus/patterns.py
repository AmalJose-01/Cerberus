"""Line patterns for JavaScript/TypeScript, PHP, Go, Java and Ruby.

These do not follow data through the program, so most are medium confidence.
"""

from __future__ import annotations

import re

from .model import Finding

JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
REQ = r"(?:req|request|ctx|c)\.(?:query|body|params|headers|cookies|nextUrl\.searchParams|request\.body)"

# extensions, rule, title, severity, confidence, pattern, fix, cwe
RULES = [(e, r, t, s, c, re.compile(p), f, w) for e, r, t, s, c, p, f, w in [
    (JS, "sql-injection", "SQL query built by joining strings", "high", "medium",
     r"(?i)(?:\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*)`\s*(?:select|insert|update|delete)\b[^`]*\$\{"
     r"|\.(?:query|execute|raw)\s*\(\s*[\"']\s*(?:select|insert|update|delete)\b[^\"']*[\"']\s*\+",
     "Put ? or $1 in the query and pass the values separately.", "CWE-89"),
    (JS, "command-injection", "Shell command built from variables", "high", "medium",
     r"(?:\b(?:child_process|cp)\.|(?<![.\w]))exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|" + REQ + ")",
     "Use execFile or spawn with a list of arguments.", "CWE-78"),
    (JS, "code-injection", "Text is run as code", "high", "medium",
     r"(?<![.\w])(?:eval|new\s+Function)\s*\(\s*(?![\"'][^\"']*[\"']\s*\)|\))", "Parse the data instead of running it.", "CWE-95"),
    (JS, "xss", "HTML inserted without escaping", "medium", "low",
     r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=|\s*[\"'`][^$\"'`]*[\"'`]\s*;?\s*$)|dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:(?!.*(?:sanitize|JSON\.stringify))|document\.write\s*\(\s*(?![\"'])|\{@html\s|\bv-html=",
     "Use text instead of HTML, or clean it with DOMPurify.", "CWE-79"),
    (JS, "tls-off", "TLS certificate checking is turned off", "high", "high",
     r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*[:=]\s*[\"']?0", "Remove this setting and trust the right CA instead.", "CWE-295"),
    (JS, "open-redirect", "Redirects to an address chosen by the user", "medium", "medium",
     r"\bredirect\s*\(\s*(?:30\d\s*,\s*)?" + REQ, "Allow only relative paths or known hosts.", "CWE-601"),
    (JS, "ssrf", "Server fetches a URL chosen by the user", "high", "medium",
     r"\b(?:fetch|axios(?:\.(?:get|post|request))?|got)\s*\(\s*" + REQ, "Allow only known hosts and block private addresses.", "CWE-918"),
    (JS, "path-traversal", "File path chosen by the user", "high", "medium",
     r"\b(?:readFile(?:Sync)?|createReadStream|writeFile(?:Sync)?|unlink(?:Sync)?|sendFile)\s*\(\s*(?:[^)]{0,80}[+,$({\s])?" + REQ,
     "Resolve the path and check that it is still inside the folder you expect.", "CWE-22"),
    (JS, "mass-assignment", "Whole request body written to the database", "medium", "medium",
     r"\.(?:create|update|updateOne|findByIdAndUpdate|insert|insertOne|upsert)\s*\(\s*(?:[^()]{0,60},\s*)?(?:\{\s*(?:data\s*:\s*)?(?:\.\.\.)?)?(?:req|request)\.body\s*[,)}]",
     "Copy only the fields the user may change.", "CWE-915"),
    (JS, "jwt-unverified", "Login token accepted without a signature", "high", "high",
     r"algorithms?\s*:\s*\[?\s*[\"']none[\"']", "Require a fixed signing algorithm.", "CWE-347"),
    (JS, "weak-random", "Security value made with Math.random()", "high", "medium",
     r"(?i)(?:token|secret|password|otp|session_?id|nonce|reset_?code)\w*\s*[:=][^=].*Math\.random\(", "Use crypto.randomUUID() or crypto.getRandomValues().", "CWE-338"),
    (JS, "secret-in-browser", "Secret uses a prefix that publishes it to the browser", "critical", "high",
     r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD)[A-Z0-9_]*", "Rename it without the public prefix, use it only on the server, and replace the key.", "CWE-200"),
    (JS, "cookie-flags", "Cookie readable by scripts", "low", "medium", r"\bhttpOnly\s*:\s*false", "Set httpOnly: true for session cookies.", "CWE-1004"),
    (JS, "token-storage", "Login token kept in localStorage", "low", "medium",
     r"(?i)localStorage\.setItem\(\s*[\"'`][^\"'`]*(?:token|jwt|session)", "Prefer an httpOnly cookie, which injected scripts cannot read.", "CWE-922"),
    (JS, "nosql-injection", "Request object used directly as a database filter", "high", "medium",
     r"\.(?:find|findOne|deleteMany|updateMany)\s*\(\s*(?:req|request)\.(?:body|query)\s*[,)]|\$where\s*[\"']?\s*:", "Convert each field to the type you expect before using it.", "CWE-943"),
    (JS, "electron-unsafe", "Web page can reach Node.js", "high", "high", r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false",
     "Keep nodeIntegration off and contextIsolation on.", "CWE-1188"),
    ((".php",), "sql-injection", "SQL query includes user input", "critical", "high",
     r"(?i)(?:mysqli?_query|->query|->exec)\s*\(.*\$_(?:GET|POST|REQUEST|COOKIE)", "Use prepared statements.", "CWE-89"),
    ((".php",), "command-injection", "Shell command includes user input", "critical", "high",
     r"(?i)\b(?:shell_exec|system|passthru|exec|popen)\s*\(.*\$_(?:GET|POST|REQUEST|COOKIE)", "Avoid the shell; otherwise wrap each argument in escapeshellarg().", "CWE-78"),
    ((".php",), "file-inclusion", "Included file chosen by the user", "critical", "high",
     r"(?i)\b(?:include|require)(?:_once)?\b.*\$_(?:GET|POST|REQUEST|COOKIE)", "Choose from a fixed list of files.", "CWE-98"),
    ((".php",), "unsafe-deserialization", "unserialize() on user input", "critical", "high", r"(?i)\bunserialize\s*\(.*\$_", "Use json_decode().", "CWE-502"),
    ((".php",), "xss", "User input printed without escaping", "high", "high",
     r"(?i)(?:\becho|<\?=)(?!.*(?:htmlspecialchars|htmlentities|intval|\(int\)))[^;]*\$_(?:GET|POST|REQUEST|COOKIE)", "Wrap it in htmlspecialchars().", "CWE-79"),
    ((".go",), "tls-off", "TLS certificate checking is turned off", "high", "high", r"InsecureSkipVerify\s*:\s*true", "Remove InsecureSkipVerify.", "CWE-295"),
    ((".go",), "sql-injection", "SQL query built with Sprintf", "high", "medium",
     r"(?i)\.(?:Query|Exec|QueryRow)(?:Context)?\(.*fmt\.Sprintf\(\s*[\"`]\s*(?:select|insert|update|delete)", "Use query placeholders.", "CWE-89"),
    ((".java", ".kt"), "sql-injection", "SQL query built by joining strings", "high", "medium",
     r"(?i)(?:createStatement\(\)\.)?execute(?:Query|Update)?\(\s*\"\s*(?:select|insert|update|delete)[^\"]*\"\s*\+", "Use PreparedStatement.", "CWE-89"),
    ((".java", ".kt"), "unsafe-deserialization", "Java object deserialization", "medium", "low", r"new\s+ObjectInputStream\s*\(", "Use JSON, or set an ObjectInputFilter.", "CWE-502"),
    ((".rb", ".erb"), "command-injection", "Shell command includes user input", "critical", "high", r"(?:\bsystem|\bexec|`)[^#\n]*#\{\s*params\b", "Pass arguments separately to system().", "CWE-78"),
    ((".rb", ".erb"), "sql-injection", "SQL condition includes user input", "critical", "high", r"\.where\(\s*\"[^\"]*#\{\s*params\b", "Use where(\"x = ?\", value).", "CWE-89"),
]]


def scan(path: str, text: str) -> list[Finding]:
    low = path.lower()
    rules = [r for r in RULES if low.endswith(r[0])]
    out, block = [], False
    for n, line in enumerate(text.splitlines(), 1) if rules else ():
        s = line.strip()
        if block or s.startswith("/*"):
            block = "*/" not in s
            continue
        if s.startswith(("//", "*", "#", "{/*")) or len(line) > 1500:
            continue
        for _, rule, title, sev, conf, rx, fix, cwe in rules:
            if rx.search(line):
                out.append(Finding(rule, title, sev, path, n, line, fix, cwe, confidence=conf))
    return out
