"""Secret and personal-ID detection: find and redact values that must not be seen or sent.

Never returns a matched value, only its kind, so a caller can report a finding
without repeating the leak.
"""
import base64
import functools
import html
import json
import re
import urllib.parse

# Words that mark a key as holding a secret wherever they sit in its name: DB_PASSWORD, clientSecret, X-Api-Key,
# OrdersSharedKey, and an ASP.NET machineKey's validationKey and decryptionKey.
SECRET_WORDS = (r"passw(?:or)?d|pwd|passphrase|(?<![a-z])pass(?![a-z])|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
                r"|(?:shared|(?:en|de)cryption|validation|signing|security|master|partner)[_-]?key"
                r"|credentials?|conn(?:ection)?[_-]?str(?:ing)?")
_NAME = rf"[\w.-]*?(?:{SECRET_WORDS})[\w.-]*"
# A JSON-escaped line break or tab ends a value where a real one does: \n and \r in quotes, also \t outside.
_QUOTED_ON_LINE = r"(?!\\[nr])"
_ON_LINE = r"(?!\\[nrt])"

# A group named v marks the secret part of a match; without one the whole match is the secret.
# A group named n holds the key's name, so a name that only refers to a secret (an id, a path, a count) is let through.
SECRET_PATTERNS = [
    ("aws-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("aws-secret", r"(?i)aws_secret_access_key[ \t]*[=:][ \t]*(?P<v>[A-Za-z0-9/+=]{40})"),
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
    # <appSetting id="ApiKey">…</appSetting>, <setting name="ApiKey" …><value>…</value>: the element's text is the value.
    # No closing tag is asked for, as cut and head shorten lines. It must hold a digit: page and .resx texts, such as
    # <label id="password">Password:</label>, have the same shape. shortcut: a password without a digit gets through.
    ("password", rf"(?i)<[\w:.-]+\s[^<>]{{0,300}}?\b(?:id|key|name)\s*=\s*\\?[\"']"
                 rf"(?P<n>[^\"'<>\\]{{0,100}}?(?:{SECRET_WORDS})[^\"'<>\\]{{0,100}})\\?[\"'][^<>]{{0,300}}>"
                 r"\s*(?:<value>\s*)?(?P<v>(?=[^<\s]*\d)[^<\s]{6,})(?=[ \t]*(?:<|\\?\r|\\?\n|\\[rn]|$))"),
    # quoted, spaces allowed: DB_PASSWORD="…", "clientSecret": "…", $env:API_TOKEN = '…'. Name and value share a line:
    # an empty api_key= at a line's end has nothing to redact, not the next line, JSON-escaped (\n) or not.
    ("password", rf"(?i)(?<![\w.-])(?P<n>{_NAME})[\"']?[ \t]*[=:][ \t]*(?P<q>[\"'])"
                 rf"(?P<v>(?:{_QUOTED_ON_LINE}[^\"'\r\n]){{6,}})(?P=q)"),
    # unquoted: DB_PASSWORD=…, Password=…; in a connection string, api_key: …, ?X-Amz-Security-Token=…&
    ("password", rf"(?i)(?<![\w.-])(?P<n>{_NAME})[\"']?[ \t]*[=:][ \t]*(?P<v>(?:{_ON_LINE}[^\s;'\",}}&]){{6,}})"),
    # a NAME  VALUE table row, as PowerShell prints Get-ChildItem env: or a hashtable
    ("password", rf"(?im)^[ \t]*(?P<n>{_NAME})[ \t]{{2,}}(?P<v>\S{{6,}})[ \t]*$"),
    # --password …, --token '…'
    ("password", r"(?i)(?<![\w-])--?(?P<n>password|passwd|pwd|pass|token|secret|api-?key|client-secret|access-key"
                 r"|secret-key)[ \t]+(?P<q>[\"']?)(?P<v>[^\s'\"]{6,})(?P=q)"),
]
GENERIC = ("password", "url-password")
# ${VAR}, $VAR, %VAR%, <placeholder>, *** masks, a bare identifier/call with no digit in it, also when a closing
# parenthesis follows it (a named argument holding a variable, a Java for loop over a collection named after the key),
# or a JS template literal built at run time (`...${expr}...`).
PLACEHOLDER = re.compile(r"^(?:[$%<*{]|\[REDACTED)|^[A-Za-z_.-]+(?:\(\))?\)*$|^`[^`]*\$\{")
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
# (a call, a generic type, an indexer: Settings.Get(...), CancellationToken<T>, config[...]), or one opening a
# parenthesis the value never closes ((ConvertTo-SecureString $x ...), cut at the first space), is not a value.
NOT_SECRET_VALUE = re.compile(r"^(?:/|~/|\.{1,2}/|[A-Za-z]:\\|https?://[^@\s]*$|[A-Za-z_][A-Za-z_.]*[(<\[]|\([^)]*$)")
# A relative file path in a Markdown code span ("the API token: `docs/howto/Get-It.md`") is where the secret is told,
# not the secret. The pattern's value stops at a backslash, so the span is read from the text itself: folders and a
# known file extension, nothing else inside the backticks.
FILE_SPAN = re.compile(r"`[\w.-]+(?:[\\/]{1,2}[\w.-]+)+\.(?:md|txt|json|ya?ml|xml|config|cs|csproj|sln|py|tsx?|jsx?|mjs|ps1"
                       r"|psm1|z?sh|sql|html|log)`")
# A quoted value of several words with an English function word among them is prose about a secret ("Same as before",
# "not used"), not the secret; a passphrase of content words (correct horse battery staple) is still one, and so is a
# value holding = (a connection string). shortcut: a passphrase that happens to hold one of these words gets through;
# drop a word from the list if real data shows one.
FUNCTION_WORDS = frozenset("a an the as to of and or nor is are was were be been am for in on at with by from not no "
                           "this that these those it its into onto than then if so but via per".split())


def _prose(value):
    words = [w.strip(".,;:!?()[]\"'").lower() for w in value.split()]
    return len(words) > 1 and "=" not in value and any(w in FUNCTION_WORDS for w in words)


def kept(m, kind):
    """True when a match is not a secret after all: a placeholder, prose, or a secret-named key holding a reference."""
    if kind not in GENERIC:
        return False
    value = m.group("v")
    at = m.start("n") if "n" in m.re.groupindex else -1
    # A key quoted in a Markdown code span: the span's closing backtick ends the value, as no backtick can be part of
    # it, and the backtick and punctuation after it no longer lift a flag such as true past the 6-character minimum.
    if at > 0 and m.string[at - 1] == "`" and "`" in value:
        value = value[:value.index("`")]
        if len(value) < 6:
            return True
    if PLACEHOLDER.search(value) or _prose(value):
        return True
    name = m.groupdict().get("n")
    return bool(name) and bool(NOT_SECRET_NAME.search(name) or NOT_SECRET_VALUE.search(value)
                               or FILE_SPAN.match(m.string, m.start("v")))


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


# A name rather than a password: words joined by _ . / : or -, or CamelCase words, a version digit allowed. Measured
# on bench/secrets (2026-12-14): skipping such cells kept all 104 of 120 table finds that were passwords and dropped
# all 62 identifier tables (test-case IDs, secret names, config keys); it lets passphrases such as river-stone-42 by.
IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[_./:-][A-Za-z0-9]+)+|(?:[A-Z][a-z]+){2,}[A-Z]?\d*")


def _secret_in(cell, offset):
    """(start, end) of the secret in a cell under a secret's name, inside any **bold** or `code`; None when, as for
    any unquoted value under a secret's name, it is under 6 characters, more than one word (prose), a placeholder,
    a path, a plain URL or a code expression, and when it is shaped like an identifier."""
    m = _WRAPPED.fullmatch(cell.strip())
    plain = re.sub(r"\\(.)", r"\1", m.group(2)) if m else ""   # Markdown escapes: \- \! \<
    if (len(plain) < 6 or len(plain.split()) > 1 or PLACEHOLDER.search(plain) or NOT_SECRET_VALUE.search(plain)
            or IDENTIFIER.fullmatch(m.group(2))):
        return None
    start = offset + len(cell) - len(cell.lstrip()) + m.start(2)
    return start, start + len(m.group(2))


def table_secrets(text):
    """(start, end, name) of each value a pipe table files under a secret's name: every cell of a column whose header
    names a secret, down to the table's end, and the value of a two-cell `| Password | value |` row."""
    if "|" not in text:
        return []
    lines, at = [], 0
    for m in _ROW_BREAK.finditer(text):
        lines.append((at, text[at:m.start()]))
        at = m.end()
    lines.append((at, text[at:]))
    cells, i = [], 0   # (offset, text, name) of each cell under a secret's name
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
                cells += [(row_start + row_cells[k][0], row_cells[k][1], head[k][1]) for k in columns
                          if k < len(row_cells)]
        elif line.lstrip().startswith("|") and len(head) == 2 and _names_secret(head[0][1]):
            cells.append((start + head[1][0], head[1][1], head[0][1]))
    return [(*span, name.strip()) for span, name in ((_secret_in(cell, offset), name) for offset, cell, name in cells)
            if span]


HETU = re.compile(r"\b(\d{2})(\d{2})(\d{2})[-+A-FU-Y](\d{3})([0-9A-FHJ-NPR-Y])\b")
HETU_CHECK = "0123456789ABCDEFHJKLMNPRSTUVWXY"


def compile_patterns(extra=()):
    """Built-in patterns plus (kind, regex) pairs from config."""
    return [(kind, re.compile(rx)) for kind, rx in [*SECRET_PATTERNS, *extra]]


DEFAULT = compile_patterns()


def _hetu_valid(m):
    dd, mm, yy, n, check = m.groups()
    return 1 <= int(dd) <= 31 and 1 <= int(mm) <= 12 and HETU_CHECK[int(dd + mm + yy + n) % 31] == check


# What a secret judge reads around a match: the rest of its line, this many characters before and after at most.
JUDGE_BEFORE, JUDGE_AFTER = 120, 80


def judge_item(kind, text, start, end, name):
    """A GENERIC match as a secret judge reads it: the key's name, the value and a short window of its line."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end < 0 else line_end
    return {"kind": kind, "key": name or "", "value": text[start:end],
            "context": text[max(line_start, start - JUDGE_BEFORE):min(line_end, end + JUDGE_AFTER)]}


def redact(text, known, patterns=DEFAULT, values=None, candidates=None, cleared=()):
    """Return (text, kinds) with known secret values, secret-shaped values and personal IDs replaced. values, when
    given, gets each value replaced. candidates, when given, gets a judge_item for each GENERIC match, the only
    kind a secret judge may clear; a GENERIC value in cleared is left as it is."""
    kinds, values = [], [] if values is None else values
    for value in known:
        if value in text:
            text = text.replace(value, "[REDACTED:known-secret]")
            kinds.append("known-secret")
            values.append(value)

    def pattern(m, kind):
        if "v" not in m.re.groupindex:
            kinds.append(kind)
            values.append(m.group(0))
            return f"[REDACTED:{kind}]"
        if kept(m, kind):
            return m.group(0)
        if kind in GENERIC:
            if m.group("v") in cleared:
                return m.group(0)
            if candidates is not None:
                candidates.append(judge_item(kind, m.string, m.start("v"), m.end("v"), m.groupdict().get("n")))
        kinds.append(kind)
        values.append(m.group("v"))
        start, end = m.start("v") - m.start(), m.end("v") - m.start()
        return m.group(0)[:start] + f"[REDACTED:{kind}]" + m.group(0)[end:]

    for kind, rx in patterns:
        text = rx.sub(lambda m, k=kind: pattern(m, k), text)
    for start, end, name in reversed(table_secrets(text)):
        if text[start:end] in cleared:
            continue
        if candidates is not None:
            candidates.append(judge_item("password", text, start, end, name))
        kinds.append("password")
        values.append(text[start:end])
        text = text[:start] + "[REDACTED:password]" + text[end:]

    def hetu(m):
        if not _hetu_valid(m):
            return m.group(0)
        kinds.append("fi-personal-id")
        values.append(m.group(0))
        return "[REDACTED:fi-personal-id]"

    return HETU.sub(hetu, text), kinds


# --- Tool output only: what a tool printed, never what a call sends (bench/secrets measured these on output) -----------
# Password hashes: bcrypt, crypt (MD5, SHA, yescrypt, Apache), Argon2, Apache Shiro, Django, ASP.NET Core Identity.
PASSWORD_HASH = (r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}"
                 r"|\$(?:1|5|6|y|apr1)\$[./A-Za-z0-9]{2,}\$[./A-Za-z0-9]{8,}"
                 r"|\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+"
                 r"|\$shiro1\$[A-Z0-9-]+\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+"
                 r"|\bpbkdf2_sha(?:256|1)\$\d+\$[A-Za-z0-9./+=]+\$[A-Za-z0-9./+=]+"
                 r"|\bAQAAAA[A-Za-z0-9+/]{60,}={0,2}")
_PAIR = r'\s*,\s*"[^"]+"\s*:\s*(?:"[^"]*"|[\w.-]+)'   # another scalar pair between the name and the value
OUTPUT_PATTERNS = [
    ("password-hash", PASSWORD_HASH),
    # {"name": "DB_PASSWORD", "insecure_value": "…"}: the value beside a JSON name or key that names a secret, as the
    # XML pair rule reads <add key=… value=…>
    ("password", rf'(?i)"(?:name|key|parameterkey)"\s*:\s*"(?P<n>[^"]*?(?:{SECRET_WORDS})[^"]*)"(?:{_PAIR}){{0,3}}'
                 rf'\s*,\s*"(?:value|insecure_value|secure_value|parametervalue)"\s*:\s*"(?P<v>[^"]{{6,}})"'),
]
# Starts only where a run of address characters starts: tried inside one, a long run (a blob, a minified line) costs
# time quadratic in its length, seconds at 32 KB, and finds nothing more.
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Test and placeholder addresses, the allowance bench/secrets/corpus.py labels by: keep the two in step.
TEST_EMAIL = re.compile(r"^first\.last@|@example\.(?:com|org)$|\.test$|@(?:users\.)?noreply\.github\.com$")
# International form only, not inside a word or base64 (a version's +build, a blob), no country code starting with 0
# (a timezone offset, a +000 placeholder): on 20,000 real outputs the looser pattern matched 33 times, 32 of them such.
PHONE = re.compile(r"(?<![\w+/=.])\+[1-9][0-9]{1,2}[ -]?[0-9]{2,4}[ -]?[0-9]{3,}(?!\w)")
# A timezone offset (+0100, +01:00) is no phone number when a date or a clock time comes just before it on its line:
# git log, ISO timestamps.
_OFFSET = re.compile(r"\+(?:0\d|1[0-4]):?[0-5]\d(?!\d)")
_DATE_OR_TIME = re.compile(r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}:\d{2})[^\n]{0,24}$")
# A command prints a variable's value bare with printenv NAME, with $NAME given to echo, printf, print, Write-Output or
# Write-Host, or with a PowerShell statement that is $env:NAME or GetEnvironmentVariable('NAME') alone; a variable a
# command only uses (curl -H "Bearer $TOKEN", ${TOKEN:+set}) prints nothing. Measured on 20,000 real outputs
# (bench/secrets/results.md): the looser rule redacted 8 outputs, all of them variables used, none printed.
_PRINTENV = re.compile(r"\bprintenv\s+(?P<n>[A-Za-z_]\w*)")
_PRINTERS = {"echo", "printf", "print", "write-output", "write-host"}
_LEADERS = {"(", "{", "do", "then", "else", "sudo", "env", "command", "builtin", "rtk", "time", "nohup", "!"}
_VAR = re.compile(r"\$(?:env:|\{)?(?P<n>[A-Za-z_]\w*)(?!\w|:?\+)")   # ${NAME:+set} prints "set", not the value
_STATEMENT_READ = re.compile(
    r"(?:^|[;{(\n]|-(?:Command|c)\s+['\"]?)\s*(?:\$env:(?P<n>[A-Za-z_]\w*)"
    r"|\[(?:System\.)?Environment\]::GetEnvironmentVariable\(\s*['\"](?P<m>[A-Za-z_]\w*)['\"]\s*\))\s*(?=['\"});\n]|$)",
    re.I | re.M)
_HEREDOC_BODY = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1[^\n]*\n.*?^[ \t]*\2[ \t]*$", re.S | re.M)
_SUBSTITUTION = re.compile(r"\$\([^()]*\)|`[^`]*`")   # its output is used, not printed
SECRET_STORE_READ = re.compile(
    r"aws\s+ssm\s+get-parameters?\b.*--with-decryption|aws\s+secretsmanager\s+get-secret-value"
    r"|security\s+find-(?:generic|internet)-password\b.*\s-w\b|kubectl\s+get\s+secrets?\b.*jsonpath"
    r"|az\s+keyvault\s+secret\s+show|gcloud\s+secrets\s+versions\s+access|\bvault\s+kv\s+get\b.*-field|\bop\s+read\b")
_GAP = re.compile(r"\s+|<[^>]*>|\*\*|`")   # what splits a value in output: a wrapped line, <wbr>, **bold**


def personal_data(text):
    """(kind, start, end) of each e-mail address outside test domains and each international phone number."""
    return ([("email", *m.span()) for m in EMAIL.finditer(text) if not TEST_EMAIL.search(m.group())]
            + [("phone", *m.span()) for m in PHONE.finditer(text)
               if not (_OFFSET.match(m.group()) and _DATE_OR_TIME.search(text, max(0, m.start() - 40), m.start()))])


def printed_names(command):
    """The names of the variables a command line prints bare; a heredoc's lines are text, not commands."""
    command = _HEREDOC_BODY.sub("", command)
    names = [m.group("n") for m in _PRINTENV.finditer(command)]
    names += [m.group("n") or m.group("m") for m in _STATEMENT_READ.finditer(command)]
    for segment in re.split(r"[;&|\n]|\$\(|`", command):
        words = segment.split()
        while words and words[0] in _LEADERS:
            words.pop(0)
        if words and words[0].lstrip("({").lower() in _PRINTERS:
            names += [m.group("n") for m in _VAR.finditer(" ".join(words[1:]))]
    return names


def bare_values(command, text):
    """(start, end) of each line that is one word of 6 or more characters, not all digits, when command prints a
    secret-named variable or reads a secret store into its output."""
    if not (any(_SECRET_WORD.search(n) and not NOT_SECRET_NAME.search(n) for n in printed_names(command))
            or SECRET_STORE_READ.search(_SUBSTITUTION.sub(" ", _HEREDOC_BODY.sub("", command)))):
        return []
    out, at = [], 0
    for line in text.splitlines(keepends=True):
        word = line.strip()
        if len(word) >= 6 and " " not in word and not word.isdigit() and "[REDACTED:" not in word:
            start = at + line.index(word)
            out.append((start, start + len(word)))
        at += len(line)
    return out


def variants(value):
    """The forms a known value takes in other encodings: itself, URL-encoded, JSON-escaped, HTML-escaped, base64."""
    b64 = base64.b64encode(value.encode()).decode()
    forms = {value, urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value), json.dumps(value)[1:-1],
             json.dumps(value, ensure_ascii=False)[1:-1], html.escape(value), html.escape(value, quote=False), b64,
             b64.rstrip("=")}
    return {f for f in forms if len(f) >= 6}


@functools.lru_cache(maxsize=4)
def known_forms(known):
    """Every form of the known values (a tuple), longest first so a form that holds another is replaced whole."""
    return sorted(set().union(*(variants(v) for v in known)), key=len, reverse=True) if known else []


def split_known(text, known):
    """(start, end) of each known value of 8 or more characters broken by whitespace or markup."""
    known = [v for v in known if len(v) >= 8]
    flat = _GAP.sub("", text) if known else ""
    known = [v for v in known if v in flat]
    if not known:   # most outputs: no position map to build
        return []
    keep, at = [], 0
    for m in _GAP.finditer(text):
        keep += range(at, m.start())
        at = m.end()
    keep += range(at, len(text))
    out = []
    for value in known:
        at = flat.find(value)
        while at >= 0:
            out.append((keep[at], keep[at + len(value) - 1] + 1))
            at = flat.find(value, at + 1)
    return out


def _replace(text, spans, kinds, values):
    """text with each (kind, start, end) replaced, overlaps merged into the first; kinds and values get each one."""
    merged = []
    for kind, start, end in sorted(spans, key=lambda s: (s[1], -s[2])):
        if merged and start < merged[-1][2]:
            merged[-1] = (merged[-1][0], merged[-1][1], max(end, merged[-1][2]))
        else:
            merged.append((kind, start, end))
    for kind, start, end in reversed(merged):
        kinds.append(kind)
        values.append(text[start:end])
        text = text[:start] + f"[REDACTED:{kind}]" + text[end:]
    return text


def redact_output(text, known, patterns, command="", values=None, candidates=None, cleared=()):
    """redact() for what a tool printed, with patterns holding OUTPUT_PATTERNS too: known values also URL-encoded,
    JSON-escaped, HTML-escaped, base64 or split by whitespace or markup; the lines a command that prints a secret
    prints bare; e-mail addresses outside test domains and international phone numbers. candidates and cleared
    as for redact()."""
    kinds, values = [], [] if values is None else values
    known = tuple(known)
    found = [o for form in known_forms(known) for o in _occurrences(text, form)] + split_known(text, known)
    text = _replace(text, [("known-secret", a, b) for a, b in found], kinds, values)
    text, more = redact(text, [], patterns, values, candidates, cleared)
    kinds += more
    text = _replace(text, [("printed-secret", a, b) for a, b in bare_values(command, text)], kinds, values)
    return _replace(text, personal_data(text), kinds, values), kinds


def _occurrences(text, value):
    out, at = [], text.find(value)
    while at >= 0:
        out.append((at, at + len(value)))
        at = text.find(value, at + 1)
    return out


def learnable(value):
    """A redacted value worth remembering for the rest of a session: 6 or more characters, not all digits, not one
    lowercase word, not a path, holding no redaction mark."""
    v = value.strip()
    return (len(v) >= 6 and not v.isdigit() and not (v.isalpha() and v.islower()) and not re.match(r"^[\\/~]", v)
            and "[REDACTED:" not in v)


# What text keeps when it goes to a model off this machine: who and where are replaced, the wording that makes
# an attack is not. Measured on clef:cloud (2026-11-06): 0 to 1 of 142 tool-output injections lost.
ANONYMIZE = [(re.compile(rx), repl) for rx, repl in [
    (r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "user@example.com"),   # from a run's start only, as EMAIL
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
