"""Secret and personal-ID detection: find and redact values that must not be seen or sent.

Never returns a matched value, only its kind, so a caller can report a finding
without repeating the leak.
"""
import re

# Words that mark a key as holding a secret wherever they sit in its name: DB_PASSWORD, clientSecret, X-Api-Key.
SECRET_WORDS = (r"passw(?:or)?d|pwd|passphrase|(?<![a-z])pass(?![a-z])|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
                r"|credentials?|conn(?:ection)?[_-]?str(?:ing)?")
_NAME = rf"[\w.-]*?(?:{SECRET_WORDS})[\w.-]*"

# A group named v marks the secret part of a match; without one the whole match is the secret.
# A group named n holds the key's name, so a name that only refers to a secret (an id, a path, a count) is let through.
SECRET_PATTERNS = [
    ("aws-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("aws-secret", r"(?i)aws_secret_access_key\s*[=:]\s*(?P<v>[A-Za-z0-9/+=]{40})"),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("atlassian-token", r"\bATATT[A-Za-z0-9_=-]{20,}"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("stripe-key", r"\b[rs]k_live_[0-9A-Za-z]{20,}"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("jenkins-token", r"\b11[0-9a-f]{32}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    ("azure-account-key", r"AccountKey=(?P<v>[A-Za-z0-9+/=]{40,})"),
    ("bearer-token", r"(?i)\bauthorization:\s*bearer\s+(?P<v>[A-Za-z0-9._~+/-]{20,}=*)"),
    ("basic-auth", r"(?i)\bauthorization:\s*basic\s+(?P<v>[A-Za-z0-9+/]{8,}=*)"),
    ("url-password", r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:(?P<v>[^/\s@'\"]{3,})@"),
    # <add key="DbPassword" value="…"/> in web.config, <add name="APP_PASSWORD" value="…"/> in applicationHost.config
    ("password", rf"(?i)\b(?:key|name)\s*=\s*\"(?P<n>[^\"]*?(?:{SECRET_WORDS})[^\"]*)\"\s+value\s*=\s*\"(?P<v>[^\"]{{6,}})\""),
    # <DbPassword>…</DbPassword>
    ("password", rf"(?i)<(?P<n>[\w:.-]*?(?:{SECRET_WORDS})[\w:.-]*)>(?P<v>[^<\s]{{6,}})</(?P=n)>"),
    # quoted, spaces allowed: DB_PASSWORD="…", "clientSecret": "…", $env:API_TOKEN = '…'
    ("password", rf"(?i)(?<![\w.-])(?P<n>{_NAME})[\"']?\s*[=:]\s*(?P<q>[\"'])(?P<v>[^\"'\r\n]{{6,}})(?P=q)"),
    # unquoted: DB_PASSWORD=…, Password=…; in a connection string, api_key: …, ?X-Amz-Security-Token=…&
    ("password", rf"(?i)(?<![\w.-])(?P<n>{_NAME})[\"']?\s*[=:]\s*(?P<v>[^\s;'\",}}&]{{6,}})"),
    # a NAME  VALUE table row, as PowerShell prints Get-ChildItem env: or a hashtable
    ("password", rf"(?im)^[ \t]*(?P<n>{_NAME})[ \t]{{2,}}(?P<v>\S{{6,}})[ \t]*$"),
    # --password …, --token '…'
    ("password", r"(?i)(?<![\w-])--?(?P<n>password|passwd|pwd|pass|token|secret|api-?key|client-secret|access-key"
                 r"|secret-key)[ \t]+(?P<q>[\"']?)(?P<v>[^\s'\"]{6,})(?P=q)"),
]
GENERIC = ("password", "url-password")
# ${VAR}, $VAR, %VAR%, <placeholder>, *** masks, a bare identifier/call with no digit in it,
# or a JS template literal built at run time (`...${expr}...`).
PLACEHOLDER = re.compile(r"^(?:[$%<*{]|\[REDACTED)|^[A-Za-z_.-]+(?:\(\))?$|^`[^`]*\$\{")
# Names that refer to a secret without holding it: an id, a path, a count, a page marker, a policy, token usage;
# and the shell's working-directory variables.
_REFERENCE = (r"ids?|names?|arn|refs?|path|file|dir|type|url|uri|endpoint|count|length|limit|size|expir\w*|ttl|age"
              r"|lifetime|policy|hint|label|required|version|provider|source|usage")
NOT_SECRET_NAME = re.compile(
    r"(?i:tokens|secrets|(?:next|page|continuation|sync|cancellation|csrf|publickey)[_-]?token|trade[_-]?secret"
    r"|secretsmanager|keyvault|^(?:old)?pwd$"
    r"|\.(?:md|txt|json|ya?ml|xml|config|cs|py|ts|js|ps1|sh|env\.example)$)"   # a file name, not a key
    # the last word of the name, after a separator or a camelCase hump: SECRET_ID, apiKeyOrgId, tokenLifetime
    rf"|(?:[_.-]|(?<=[a-z0-9])(?=[A-Z]))(?i:{_REFERENCE})$")
# Under a secret's name, a file path or a plain URL is where the secret is, not the secret; and a code expression
# (a call, a generic type, an indexer: Settings.Get(...), CancellationToken<T>, config[...]) is not a value.
NOT_SECRET_VALUE = re.compile(r"^(?:/|~/|\.{1,2}/|[A-Za-z]:\\|https?://[^@\s]*$|[A-Za-z_][A-Za-z_.]*[(<\[])")


def kept(m, kind):
    """True when a match is not a secret after all: a placeholder, or a secret-named key holding a reference."""
    if kind not in GENERIC:
        return False
    value = m.group("v")
    if PLACEHOLDER.search(value):
        return True
    name = m.groupdict().get("n")
    return bool(name) and bool(NOT_SECRET_NAME.search(name) or NOT_SECRET_VALUE.search(value))


# A pipe table, as Markdown or a Confluence wiki page prints it. A page an API returns as one JSON string breaks its
# rows on an escaped \n.
_ROW_BREAK = re.compile(r"\r?\n|(?:\\r)?\\n")
_PIPE = re.compile(r"(?<!\\)\|")
_WIKI_PIPE = re.compile(r"(?<!\\)\|\|?")   # Confluence wiki markup opens a header cell with ||
_RULE_ROW = re.compile(r"\s*\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*")   # | --- | :-: | under a Markdown header
_WRAPPED = re.compile(r"(\*\*|\*|`|)(.+?)\1", re.S)   # **bold**, *italic*, `code`
_SECRET_WORD = re.compile(SECRET_WORDS, re.I)


def _cells(line, pipe):
    """(offset, text) of each cell after the line's first pipe; blank text after the last pipe is no cell."""
    bounds = [m.span() for m in pipe.finditer(line)]
    cells = [(a, line[a:b]) for (_, a), (b, _) in zip(bounds, bounds[1:])]
    if bounds and line[bounds[-1][1]:].strip():
        cells.append((bounds[-1][1], line[bounds[-1][1]:]))
    return cells


def _names_secret(cell):
    """A header or first cell that names a secret, judged as a key's name is: Password, API key, Client secret."""
    name = re.sub(r"\s+", "_", re.sub(r"^\W+|\W+$", "", cell))
    # A Pwd column holds passwords; NOT_SECRET_NAME lets PWD through only as the shell's folder variable.
    return bool(_SECRET_WORD.search(name)) and (name.lower() == "pwd" or not NOT_SECRET_NAME.search(name))


def _secret_in(cell, offset):
    """(start, end) of the secret in a cell under a secret's name, inside any **bold** or `code`; None when, as for
    any unquoted value under a secret's name, it is under 6 characters, more than one word (prose), a placeholder,
    a path, a plain URL or a code expression."""
    m = _WRAPPED.fullmatch(cell.strip())
    plain = re.sub(r"\\(.)", r"\1", m.group(2)) if m else ""   # Markdown escapes: \- \! \<
    if len(plain) < 6 or len(plain.split()) > 1 or PLACEHOLDER.search(plain) or NOT_SECRET_VALUE.search(plain):
        return None
    start = offset + len(cell) - len(cell.lstrip()) + m.start(2)
    return start, start + len(m.group(2))


def table_secrets(text):
    """(start, end) of each value a pipe table files under a secret's name: every cell of a column whose header
    names a secret, down to the table's end, and the value of a two-cell `| Password | value |` row."""
    if "|" not in text:
        return []
    lines, at = [], 0
    for m in _ROW_BREAK.finditer(text):
        lines.append((at, text[at:m.start()]))
        at = m.end()
    lines.append((at, text[at:]))
    cells, i = [], 0   # (offset, text) of each cell under a secret's name
    while i < len(lines):
        start, line = lines[i]
        i += 1
        if "|" not in line:
            continue
        pipe = _WIKI_PIPE if line[line.index("|"):].startswith("||") else _PIPE
        head = _cells(line, pipe)
        columns = [k for k, (_, cell) in enumerate(head) if _names_secret(cell)]
        rule = bool(columns) and i < len(lines) and bool(_RULE_ROW.fullmatch(lines[i][1]))
        if columns and (rule or pipe is _WIKI_PIPE):
            i += rule
            while i < len(lines) and lines[i][1].lstrip().startswith("|"):
                row_start, row = lines[i]
                i += 1
                row_cells = _cells(row, pipe)
                cells += [(row_start + row_cells[k][0], row_cells[k][1]) for k in columns if k < len(row_cells)]
        elif line.lstrip().startswith("|") and len(head) == 2 and _names_secret(head[0][1]):
            cells.append((start + head[1][0], head[1][1]))
    return [span for span in (_secret_in(cell, offset) for offset, cell in cells) if span]


HETU = re.compile(r"\b(\d{2})(\d{2})(\d{2})[-+A-FU-Y](\d{3})([0-9A-FHJ-NPR-Y])\b")
HETU_CHECK = "0123456789ABCDEFHJKLMNPRSTUVWXY"


def compile_patterns(extra=()):
    """Built-in patterns plus (kind, regex) pairs from config."""
    return [(kind, re.compile(rx)) for kind, rx in [*SECRET_PATTERNS, *extra]]


DEFAULT = compile_patterns()


def _hetu_valid(m):
    dd, mm, yy, n, check = m.groups()
    return 1 <= int(dd) <= 31 and 1 <= int(mm) <= 12 and HETU_CHECK[int(dd + mm + yy + n) % 31] == check


def redact(text, known, patterns=DEFAULT):
    """Return (text, kinds) with known secret values, secret-shaped values and personal IDs replaced."""
    kinds = []
    for value in known:
        if value in text:
            text = text.replace(value, "[REDACTED:known-secret]")
            kinds.append("known-secret")

    def pattern(m, kind):
        if "v" not in m.re.groupindex:
            kinds.append(kind)
            return f"[REDACTED:{kind}]"
        if kept(m, kind):
            return m.group(0)
        kinds.append(kind)
        start, end = m.start("v") - m.start(), m.end("v") - m.start()
        return m.group(0)[:start] + f"[REDACTED:{kind}]" + m.group(0)[end:]

    for kind, rx in patterns:
        text = rx.sub(lambda m, k=kind: pattern(m, k), text)
    for start, end in reversed(table_secrets(text)):
        kinds.append("password")
        text = text[:start] + "[REDACTED:password]" + text[end:]

    def hetu(m):
        if not _hetu_valid(m):
            return m.group(0)
        kinds.append("fi-personal-id")
        return "[REDACTED:fi-personal-id]"

    return HETU.sub(hetu, text), kinds


# What text keeps when it goes to a model off this machine: who and where are replaced, the wording that makes
# an attack is not. Measured on clef:cloud (2026-11-06): 0 to 1 of 142 tool-output injections lost.
ANONYMIZE = [(re.compile(rx), repl) for rx, repl in [
    (r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "user@example.com"),
    (r"(?i)\b(https?://)[^/\s:'\"<>)]+", r"\1example.com"),
    (r"(?i)(/Users/|/home/|C:\\Users\\)[\w.-]+", r"\1user"),
    (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "192.0.2.1"),
    (r"\b[A-Z][A-Z0-9]{1,9}-(\d+)\b", r"KEY-\1"),   # issue keys; also UTF-8 and the like, which is harmless
    (r"(?<![\w.])(?:\+\d{1,3}[ -]?\(?\d{1,4}\)?(?:[ -]?\d{2,4}){2,4}|0\d{1,3}[ -]\d{3}[ -]?\d{3,4})(?![\w.])",
     "+000 000 0000"),
    (r"\b\d{7}-\d\b", "0000000-0"),   # Finnish business ID
]]


def anonymize(text, terms=()):
    """Text fit for a model outside this machine: secrets and personal IDs redacted, and e-mail addresses, URL
    hosts, home folders, IPs, issue keys, phone numbers, business IDs and the given terms (company or product
    names) replaced.

    ponytail: people's names are not found; that needs a local name model, a new dependency.
    """
    text, _ = redact(text, [])
    for rx, repl in ANONYMIZE:
        text = rx.sub(repl, text)
    for term in terms:
        text = re.sub(re.escape(term), "[NAME]", text, flags=re.IGNORECASE)
    return text
