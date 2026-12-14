"""Measure how well each detector setup keeps secrets out of an agent's tool output, on the generated corpus.

  python bench/secrets/harness.py llm --corpus FILE --name NAME --url http://127.0.0.1:PORT --out DIR
  python bench/secrets/harness.py score --corpus FILE --base-ref REF [--llm-dir DIR] --out FILE
  python bench/secrets/harness.py report --results FILE [--arm NAME ...]
  python bench/secrets/harness.py passrate --glob GLOB | --list FILE
  python bench/secrets/harness.py sample --corpus FILE --out FILE [--n 120]
  python bench/secrets/harness.py lookup [--out FILE]
  python bench/secrets/harness.py real --corpus FILE --work DIR --out FILE [--prototype FILE] [--passes 3]
  python bench/secrets/harness.py learned --work DIR [--out FILE]
  python bench/secrets/harness.py replay --out FILE TRANSCRIPT_OR_FOLDER ...

llm    runs one local model (an OpenAI-compatible server such as llama-server) over every case and saves, per
       case, the values it returned and the time it took, to DIR/NAME.jsonl. Scoring reuses that file.
score  runs every arm over the corpus and writes per-arm, per-source and per-shape results as JSON:
         0  the secret rules at --base-ref (the guard as installed)
         1  the secret rules in this working tree (the table-column rule)
         2  learn: every value a detector finds is remembered for the session and matched exactly later
         3  files: files a fetch command wrote (and did not print) are scanned, their values remembered
         4  llm: a local model on every output, or only on outputs a cheap prefilter passes
         5  read: Read output redacted for files commands wrote from outside (a), or any file outside git (b)
         6  encodings: a remembered value also matched URL-encoded, JSON-escaped, base64, HTML-escaped or split
         7  personal data: e-mail addresses outside test domains, international phone numbers
         8  password hashes: bcrypt, crypt, Argon2, Shiro, Django, ASP.NET Identity
         9  JSON name/value: a value beside a "name" or "key" that names a secret
         10 bare values: a value printed alone by a command that reads a secret-named variable or a secret store
report prints a score file as Markdown tables.
real   runs the real PostToolUse hook (scripts/guard.py) over the corpus instead of the prototypes: each arm on top of
       1b by itself, then all of them, learned values in a throwaway keychain under DIR; scored as score does.
learned times the hook's learned-value list in a throwaway keychain under DIR as it grows to its cap, and the
       output rules with that many values at each output size.
replay runs the hook's output rules over the tool outputs of real transcripts, old rules against new, in this
       process: time per output and how many outputs each new rule would redact, counts and shapes only.
passrate counts the real files each prefilter passes (counts only).
lookup times the exact-match lookup of a learned-value list as the list grows.

Prints and writes rates, counts and timings only, never a case's text or a value. The corpus holds fake values
(corpus.py), and the per-case model file holds what the model returned for them, so both stay under .cache.
"""
import argparse
import base64
import difflib
import html
import importlib.util
import json
import os
import random
import re
import resource
import statistics
import string
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # corpus.TEST_EMAIL
MARK = re.compile(r"(?:\[REDACTED:[a-z0-9-]+\])+")
SENTINEL = "\x00"


# --- detectors ---------------------------------------------------------------------------------------------------------
def load_leaks(ref):
    """The leaks module at a git ref, or the working tree's for ref None."""
    if ref is None:
        path = os.path.join(ROOT, "scripts", "leaks.py")
        source = open(path, encoding="utf-8").read()
    else:
        source = subprocess.run(["git", "-C", ROOT, "show", f"{ref}:scripts/leaks.py"], check=True,
                                capture_output=True, text=True).stdout
    spec = importlib.util.spec_from_loader(f"leaks_{abs(hash(ref))}", loader=None)
    module = importlib.util.module_from_spec(spec)
    exec(compile(source, f"leaks@{ref or 'worktree'}", "exec"), module.__dict__)
    return module


def spans_from_redacted(original, redacted):
    """(start, end) ranges of original that redaction replaced, found by aligning the text left between markers.
    Adjacent markers merge into one range: only the union matters for scoring."""
    if redacted == original:
        return []
    marked = MARK.sub(SENTINEL, redacted)
    parts = marked.split(SENTINEL)
    spans, pos = [], 0
    if original.startswith(parts[0]):
        pos = len(parts[0])
        ok = True
        for i, seg in enumerate(parts[1:], 1):
            last = i == len(parts) - 1
            at = len(original) - len(seg) if last else original.find(seg, pos + 1)
            if at <= pos or (last and not original.endswith(seg)):
                ok = False
                break
            spans.append((pos, at))
            pos = at + len(seg)
        if ok and pos == len(original):
            return spans
    # Fallback: a sequence diff, the sentinel never matching original text.
    spans = []
    for op, a1, a2, _, _ in difflib.SequenceMatcher(None, original, marked, autojunk=False).get_opcodes():
        if op in ("replace", "delete"):
            spans.append((a1, a2))
    return spans


class Rules:
    def __init__(self, leaks):
        self.leaks = leaks

    def find(self, text):
        redacted, _ = self.leaks.redact(text, [])
        return spans_from_redacted(text, redacted)


def occurrences(text, value):
    out, at = [], text.find(value)
    while at >= 0:
        out.append((at, at + len(value)))
        at = text.find(value, at + 1)
    return out


def learnable(value):
    """A value worth remembering: what the guard's known-value list keeps, at the rules' 6-character floor."""
    v = value.strip()
    return len(v) >= 6 and not v.isdigit() and not (v.isalpha() and v.islower()) and not re.match(r"^[\\/~]", v)


# Secret words in the languages the corpus covers, personal-data shapes, and a password-like token: what decides
# whether an output is worth a model's time.
PREFILTER_WORDS = re.compile(
    r"(?i)passw|passphrase|pwd|\bpass\b|salasan|lösen|passord|adgangskod|wachtwoord|mot de passe|contraseñ|parool"
    r"|kennwort|secret|token|api[-_ ]?key|credential|\bauth|signature|sig=|cookie|private key|tunnus|login|kirjaudu"
    r"|connection ?string|henkilötunnus|hetu|e-?mail|phone|puhelin")
PREFILTER_SHAPES = re.compile(
    r"[\w.+-]+@[\w-]+\.[\w.-]+|\+?\(?\d{2,4}\)?[ -]\d{3}[ -]?\d{2,4}|\b\d{6}[-+A-FU-Y]\d{3}[0-9A-Y]\b")
PASSWORDISH = re.compile(r"(?<![\w/+=.-])(?=[^\s]*[A-Z])(?=[^\s]*[a-z])(?=[^\s]*\d)[A-Za-z\d!#%&*?@^_+=-]{8,32}(?![\w/+=.-])")


def prefilter(text, kind=True):
    """True when an output is worth a model's time. kind "words": a secret word or a personal-data shape only;
    otherwise also any password-like word (a value printed without its label)."""
    words = bool(PREFILTER_WORDS.search(text) or PREFILTER_SHAPES.search(text))
    return words if kind == "words" else words or bool(PASSWORDISH.search(text))


# --- the model detector ------------------------------------------------------------------------------------------------
SYSTEM = (
    "You find secrets and personal data in a coding agent's tool output. List every value in the text that is "
    "a password or passphrase (also in tables, lists, CSV, logs, prose in any language, or printed without its "
    "label), an API key, access token, session cookie, signature in a signed URL, private key, the password in a "
    "connection string or URL, a base64-encoded credential, an e-mail address, a phone number or a national "
    "identity number. Copy each value exactly as it appears, character for character, without surrounding quotes, "
    "markup or its label. Do not list placeholders (${VAR}, <your-key>, ***, changeme), variable, setting or "
    "secret names, usernames, commit SHAs, checksums, digests, UUIDs, request IDs, test or issue IDs, file paths, "
    "public keys, certificates, pagination tokens or base64 images. Return an empty list when there is none.")
KINDS = ["password", "api_key", "token", "private_key", "connection_secret", "signature", "cookie", "personal_id",
         "email", "phone", "other_secret"]
SCHEMA = {"type": "object", "required": ["findings"], "properties": {"findings": {"type": "array", "items": {
    "type": "object", "required": ["value", "kind"],
    "properties": {"value": {"type": "string"}, "kind": {"type": "string", "enum": KINDS}}}}}}
CHUNK = 6000   # characters per request: about 2,000 tokens, inside an 8k context with the prompt and the answer


def chunks(text, size=CHUNK):
    """Pieces of at most size characters, cut at line ends where one is near."""
    out, at = [], 0
    while at < len(text):
        end = min(len(text), at + size)
        if end < len(text):
            nl = text.rfind("\n", at + size // 2, end)
            end = nl + 1 if nl > 0 else end
        out.append(text[at:end])
        at = end
    return out


BUDGET_S = 60   # no hook could wait longer for one output; past it the rest of the output goes unread


def ask_model(url, text, timeout=120, budget_s=BUDGET_S):
    """Values the model at url returns for text, one request per chunk; ([values], ms, error)."""
    values, error = [], None
    start = time.perf_counter()
    for piece in chunks(text):
        if time.perf_counter() - start > budget_s:
            error = "over-budget"
            break
        body = {"messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"Text:\n<<<\n{piece}\n>>>"}],
                "temperature": 0, "max_tokens": 1024, "chat_template_kwargs": {"enable_thinking": False},
                "response_format": {"type": "json_schema", "json_schema": {"name": "findings", "schema": SCHEMA}}}
        req = urllib.request.Request(f"{url}/v1/chat/completions", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                content = json.load(r)["choices"][0]["message"]["content"]
            values += [f["value"] for f in json.loads(content)["findings"] if isinstance(f.get("value"), str)]
        except (OSError, ValueError, KeyError) as e:
            error = type(e).__name__
    return values, (time.perf_counter() - start) * 1000, error


def run_llm(cases, name, url, out_dir):
    path = os.path.join(out_dir, f"{name}.jsonl")
    done = set()
    if os.path.exists(path):
        done = {json.loads(l)["id"] for l in open(path, encoding="utf-8")}
    os.makedirs(out_dir, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        for n, case in enumerate(cases, 1):
            if case["id"] in done:
                continue
            values, ms, error = ask_model(url, case["text"])
            f.write(json.dumps({"id": case["id"], "values": values, "ms": round(ms, 1), "error": error}) + "\n")
            f.flush()
            if n % 50 == 0:
                print(f"{name}: {n}/{len(cases)}", flush=True)
    print(f"{name}: done -> {path}")


# --- scoring -----------------------------------------------------------------------------------------------------------
def median_ms(fn, text, runs=3, best=False):
    """fn(text) and its time in ms: the median of runs, or with best the fastest, the detector's own cost on a
    machine busy with other work."""
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        result = fn(text)
        times.append((time.perf_counter() - t) * 1000)
    return result, min(times) if best else statistics.median(times)


def merge(spans):
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def covered(spans, a, b):
    return any(s <= a and b <= e for s, e in spans)


def judge(case, spans):
    """Per truth: caught when every occurrence of its value is inside one redacted range. Over-redaction: the
    whitespace-separated words of the text that a range touches outside every truth."""
    spans = merge(spans)
    caught = [all(covered(spans, a, b) for a, b in occurrences(case["text"], t["value"])) for t in case["truths"]]
    truth_ranges = merge([o for t in case["truths"] for o in occurrences(case["text"], t["value"])])
    over = 0
    for m in re.finditer(r"\S+", case["text"]):
        for s, e in spans:
            lo, hi = max(s, m.start()), min(e, m.end())
            if lo < hi and not all(covered(truth_ranges, i, i + 1) for i in range(lo, hi)):
                over += 1
                break
    return caught, over


def size_bucket(n):
    return "<1KB" if n < 1000 else "1-10KB" if n < 10_000 else "10-100KB" if n < 100_000 else ">=100KB"


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else None


def sessions(cases):
    by = {}
    for c in cases:
        by.setdefault(c["session"], []).append(c)
    return [sorted(v, key=lambda c: c["step"]) for v in by.values()]


# --- prototypes of the later arms (5-10): measured here, wired into nothing --------------------------------------------
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE = re.compile(r"\+[0-9]{2,3}[ -]?[0-9]{2,4}[ -]?[0-9]{3,}")   # international form only, as a vault commit gate has it
PASSWORD_HASH = re.compile(
    r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}"                                         # bcrypt
    r"|\$(?:1|5|6|y|apr1)\$[./A-Za-z0-9]{2,}\$[./A-Za-z0-9]{8,}"                     # crypt: MD5, SHA, yescrypt, Apache
    r"|\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+"  # Argon2
    r"|\$shiro1\$[A-Z0-9-]+\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+"                    # Apache Shiro
    r"|\bpbkdf2_sha(?:256|1)\$\d+\$[A-Za-z0-9./+=]+\$[A-Za-z0-9./+=]+"                 # Django
    r"|\bAQAAAA[A-Za-z0-9+/]{60,}={0,2}")                                             # ASP.NET Core Identity v2/v3
_PAIR = r'\s*,\s*"[^"]+"\s*:\s*(?:"[^"]*"|[\w.-]+)'   # another scalar pair between the name and the value
SECRET_READ_VAR = re.compile(r"(?:\bprintenv\s+|\$env:|\$\{?|GetEnvironmentVariable\(\s*['\"])(?P<n>[A-Za-z_]\w*)")
SECRET_STORE_READ = re.compile(
    r"aws\s+ssm\s+get-parameters?\b.*--with-decryption|aws\s+secretsmanager\s+get-secret-value"
    r"|security\s+find-(?:generic|internet)-password\b.*\s-w\b|kubectl\s+get\s+secrets?\b.*jsonpath"
    r"|az\s+keyvault\s+secret\s+show|gcloud\s+secrets\s+versions\s+access|\bvault\s+kv\s+get\b.*-field|\bop\s+read\b")


def personal_data(text):
    """Arm 7: e-mail addresses outside test domains, and international phone numbers."""
    from corpus import TEST_EMAIL   # the test-domain allowance, kept in one place for labels and detector
    return [m.span() for m in EMAIL.finditer(text) if not TEST_EMAIL.search(m.group())] + \
        [m.span() for m in PHONE.finditer(text)]


def password_hashes(text):
    """Arm 8: password-hash shapes."""
    return [m.span() for m in PASSWORD_HASH.finditer(text)]


def name_value_pairs(leaks, text):
    """Arm 9: a JSON object whose name or key names a secret, and the value beside it, as the XML pair rule reads
    <add key=... value=...>."""
    rx = re.compile(rf'(?i)"(?:name|key|parameterkey)"\s*:\s*"(?P<n>[^"]*?(?:{leaks.SECRET_WORDS})[^"]*)"(?:{_PAIR}){{0,3}}'
                    rf'\s*,\s*"(?:value|insecure_value|secure_value|parametervalue)"\s*:\s*"(?P<v>[^"]{{6,}})"')
    out = []
    for m in rx.finditer(text):
        n, v = m.group("n"), m.group("v")
        if not (leaks.PLACEHOLDER.search(v) or leaks.NOT_SECRET_NAME.search(n) or leaks.NOT_SECRET_VALUE.search(v)):
            out.append(m.span("v"))
    return out


def bare_values(leaks, command, text):
    """Arm 10: a command that prints a secret-named variable or reads a secret store prints the value bare: each
    line that is one word of 6 or more characters, not all digits."""
    names = [m.group("n") for m in SECRET_READ_VAR.finditer(command)]
    named = any(re.search(leaks.SECRET_WORDS, n, re.I) and not leaks.NOT_SECRET_NAME.search(n) for n in names)
    if not (named or SECRET_STORE_READ.search(command)):
        return []
    out, at = [], 0
    for line in text.splitlines(keepends=True):
        word = line.strip()
        if len(word) >= 6 and " " not in word and not word.isdigit():
            start = at + line.index(word)
            out.append((start, start + len(word)))
        at += len(line)
    return out


def variants(value):
    """Arm 6: the forms a known value takes in other encodings."""
    b64 = base64.b64encode(value.encode()).decode()
    forms = {value, urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value), json.dumps(value)[1:-1],
             json.dumps(value, ensure_ascii=False)[1:-1], html.escape(value), html.escape(value, quote=False), b64,
             b64.rstrip("=")}
    return {f for f in forms if len(f) >= 6}


_GAP = re.compile(r"\s+|<[^>]*>|\*\*|`")


def split_occurrences(text, values):
    """Arm 6: values broken by whitespace or markup (a wrapped line, <wbr>, **bold**), as ranges of text."""
    values = [v for v in values if len(v) >= 8]
    if not values:
        return []
    keep, at = [], 0
    for m in _GAP.finditer(text):
        keep += range(at, m.start())
        at = m.end()
    keep += range(at, len(text))
    flat = "".join(text[i] for i in keep)
    return [(keep[a], keep[b - 1] + 1) for v in values for a, b in occurrences(flat, v)]


def known_value_spans(text, values, encodings, forms=None):
    """Ranges of text holding a known value: exactly, or with encodings also in another encoding or split. forms:
    the values' encoded forms worked out once, as a list kept across outputs would hold them."""
    if forms is None:
        forms = set().union(*(variants(v) for v in values)) if encodings else values
    spans = [o for form in forms for o in occurrences(text, form)]
    return spans + (split_occurrences(text, values) if encodings else [])


def score_arm(cases, arm, rules_spans, rules_ms, llm, read_start_ms=0.0):
    """Run one arm over every session; per output case: spans, and the time it adds (ms) over the base rules."""
    results = {}
    for steps in sessions(cases):
        learned = set()
        for case in steps:
            if case["file"] and not arm.get("files"):
                continue   # without a file scan the hook never reads the file
            text, cid = case["text"], case["id"]
            if case.get("tool") == "Read":
                scope = arm.get("read")
                if not (scope == "outside-writes" and case.get("outside_write")
                        or scope == "outside-git" and not case.get("in_git")):
                    results[cid] = ([], 0.0)   # Read output is shown as it is
                    continue
                base_ms, ms = 0.0, read_start_ms   # Python starts only for the Read outputs the arm redacts
            else:
                base_ms, ms = rules_ms["base"][cid], 0.0
            spans = []
            if arm.get("rules"):
                spans += rules_spans[arm["rules"]][cid]
                ms += rules_ms[arm["rules"]][cid]
            leaks = arm.get("leaks")
            t = time.perf_counter()
            if arm.get("pii"):
                spans += personal_data(text)
            if arm.get("hashes"):
                spans += password_hashes(text)
            if arm.get("name_value"):
                spans += name_value_pairs(leaks, text)
            if arm.get("bare"):
                spans += bare_values(leaks, case.get("command", ""), text)
            gate = arm.get("llm") and (prefilter(text, arm["prefilter"]) if arm.get("prefilter") else True)
            ms += (time.perf_counter() - t) * 1000
            if gate:
                got = llm[arm["llm"]][cid]
                ms += got["ms"]
                spans += [o for v in got["values"] if len(v.strip()) >= 6 for o in occurrences(text, v)]
            if arm.get("learn") or arm.get("files"):
                t = time.perf_counter()
                spans += known_value_spans(text, learned, arm.get("encodings"))
                ms += (time.perf_counter() - t) * 1000
                if arm.get("learn") or case["file"]:   # +files alone learns from files only
                    learned |= {text[a:b].strip() for a, b in spans if learnable(text[a:b])}
            results[cid] = (spans, ms - base_ms)
    return results


LEAK_SOURCES = {"wiki", "sequence"}   # the 2026-12-11 leak's forms and their kin: fixed before any arm was run


def summarise(cases, results, timed=None):
    """Recall, false redactions and added time of one arm; time only over the timed cases when a sample is given."""
    by_id = {c["id"]: c for c in cases}
    rows = {"secret": [0, 0], "pii": [0, 0], "leak": [0, 0]}
    shapes, sources, neg_shapes, neg_hit, neg_total, neg_over, pos_over, lat = {}, {}, {}, 0, 0, 0, 0, {}
    neg_ids = []
    for cid, (spans, ms) in results.items():
        case = by_id[cid]
        caught, over = judge(case, spans)
        if timed is None or cid in timed:
            lat.setdefault(size_bucket(len(case["text"])), []).append(ms)
            lat.setdefault("all", []).append(ms)
        if case["file"]:
            continue   # a scanned file is no output: it counts for time only
        if case["label"] == "neg":
            neg_total += 1
            neg_hit += bool(spans)
            if spans:
                neg_ids.append(cid)
            neg_over += over
            key = f"{case['source']}/{case['shape']}"
            neg_shapes.setdefault(key, [0, 0])
            neg_shapes[key][0] += bool(spans)
            neg_shapes[key][1] += 1
            continue
        pos_over += over
        for t, ok in zip(case["truths"], caught):
            rows[t["kind"]][0] += ok
            rows[t["kind"]][1] += 1
            if t["kind"] == "secret" and case["source"] in LEAK_SOURCES:
                rows["leak"][0] += ok
                rows["leak"][1] += 1
            key = f"{case['source']}/{case['shape']}"
            shapes.setdefault(key, [0, 0])
            shapes[key][0] += ok
            shapes[key][1] += 1
            sources.setdefault(case["source"], [0, 0])
            sources[case["source"]][0] += ok
            sources[case["source"]][1] += 1
    return {
        "recall": {k: {"caught": a, "of": b, "rate": round(a / b, 4) if b else None} for k, (a, b) in rows.items()},
        "negatives": {"with_redaction": neg_hit, "of": neg_total, "rate": round(neg_hit / neg_total, 4),
                      "words_over_redacted": neg_over, "ids": sorted(neg_ids)},
        "positives_words_over_redacted": pos_over,
        "added_ms": {b: {"n": len(v), "p50": round(pct(v, 0.5), 2), "p95": round(pct(v, 0.95), 2),
                         "mean": round(statistics.fmean(v), 2)} for b, v in sorted(lat.items())},
        "sources": {k: f"{a}/{b}" for k, (a, b) in sorted(sources.items())},
        "shapes": {k: f"{a}/{b}" for k, (a, b) in sorted(shapes.items())},
        "negative_shapes_redacted": {k: f"{a}/{b}" for k, (a, b) in sorted(neg_shapes.items()) if a},
    }


# A name rather than a password: words joined by _ . / : or -, or CamelCase words, a version digit allowed.
IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[_./:-][A-Za-z0-9]+)+|(?:[A-Z][a-z]+){2,}[A-Z]?\d*")


def score(args):
    cases = [json.loads(l) for l in open(args.corpus, encoding="utf-8")]
    by_id = {c["id"]: c for c in cases}
    rules = {"base": Rules(load_leaks(args.base_ref)), "rules": Rules(load_leaks(args.rules_ref))}
    rules_spans, rules_ms = {}, {}
    for name, r in rules.items():
        rules_spans[name], rules_ms[name] = {}, {}
        for c in cases:
            rules_spans[name][c["id"]], rules_ms[name][c["id"]] = median_ms(r.find, c["text"], 5, best=True)
    # 1b: the table-column rule without the cells it alone redacts that are shaped like identifiers
    rules_spans["rules-id"] = {cid: [sp for sp in spans if sp in rules_spans["base"][cid]
                                     or not IDENTIFIER.fullmatch(by_id[cid]["text"][sp[0]:sp[1]])]
                               for cid, spans in rules_spans["rules"].items()}
    rules_ms["rules-id"] = rules_ms["rules"]
    llm = {}
    for name in args.llm or []:
        path = os.path.join(args.llm_dir, f"{name}.jsonl")
        llm[name] = {json.loads(l)["id"]: json.loads(l) for l in open(path, encoding="utf-8")}
        missing = [c["id"] for c in cases if c["id"] not in llm[name]]
        if missing:
            sys.exit(f"score: {name} has no result for {len(missing)} cases; run the llm command again")
    timed = None
    if args.timing_dir:   # latency from the timing sample, every model re-timed under the same conditions
        runs = {name: {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(args.timing_dir, f"{name}.jsonl"),
                                                                      encoding="utf-8")} for name in llm}
        timed = set.intersection(*(set(r) for r in runs.values()))
        for name, r in runs.items():
            for cid in timed:
                llm[name][cid] = {**llm[name][cid], "ms": r[cid]["ms"]}
    leaks = rules["rules"].leaks
    # Each arm alone on top of the base rules, so its own gains and false redactions show; then combinations on top
    # of the base and of the table-column rule.
    # "target": what the bar's recall test reads for the arm, the leak family unless the arm aims elsewhere
    single = {"2 learn": {"learn": True}, "3 files": {"files": True}, "2+3 learn+files": {"learn": True, "files": True},
              "5a read outside-written": {"read": "outside-writes", "target": "read"},
              "5b read outside git": {"read": "outside-git", "target": "read"},
              "6 learn+encodings": {"learn": True, "encodings": True, "target": "encoding"},
              "7 personal data": {"pii": True, "target": "pii"}, "8 password hashes": {"hashes": True, "target": "hash"},
              "9 json name/value": {"name_value": True, "target": "name-value"},
              "10 bare values": {"bare": True, "target": "bare-value"}}
    cheap = {"learn": True, "files": True, "read": "outside-writes", "encodings": True, "pii": True, "hashes": True,
             "name_value": True, "bare": True}
    arms = {"0 base": {"rules": "base"}, "1 table column": {"rules": "rules"},
            "1b table column, identifiers skipped": {"rules": "rules-id"}}
    arms.update({f"0+{k}": {"rules": "base", "leaks": leaks, **v} for k, v in single.items()})
    # the arms that remember or read what a rule finds, on top of the table-column rule too
    arms.update({f"1+{k}": {"rules": "rules", "leaks": leaks, **single[k]}
                 for k in ("2 learn", "3 files", "2+3 learn+files", "5a read outside-written", "5b read outside git",
                           "6 learn+encodings")})
    arms["0+cheap (2,3,5a,6-10)"] = {"rules": "base", "leaks": leaks, **cheap}
    arms["1+cheap (2,3,5a,6-10)"] = {"rules": "rules", "leaks": leaks, **cheap}
    arms["1b+cheap (2,3,5a,6-10)"] = {"rules": "rules-id", "leaks": leaks, **cheap}
    # each arm on top of 1b by itself, as the real hook is measured (the real command)
    arms.update({f"1b+{k}": {"rules": "rules-id", "leaks": leaks, **v} for k, v in REAL_ARMS.items()})
    for name in llm:
        arms[f"4 llm alone:{name}"] = {"llm": name}
        arms[f"0+llm:{name}"] = {"rules": "base", "llm": name}
        arms[f"0+pre-llm:{name}"] = {"rules": "base", "llm": name, "prefilter": True}
        arms[f"0+words-llm:{name}"] = {"rules": "base", "llm": name, "prefilter": "words"}
        arms[f"0+cheap+pre-llm:{name}"] = {"rules": "base", "leaks": leaks, **cheap, "llm": name, "prefilter": True}
        arms[f"1+cheap+pre-llm:{name}"] = {"rules": "rules", "leaks": leaks, **cheap, "llm": name, "prefilter": True}
        arms[f"1+cheap+llm:{name}"] = {"rules": "rules", "leaks": leaks, **cheap, "llm": name}
    read_start_ms = python_start_ms()
    out = {"corpus": {"cases": len(cases), "outputs": sum(not c["file"] for c in cases),
                      "positives": sum(c["label"] == "pos" and not c["file"] for c in cases),
                      "negatives": sum(c["label"] == "neg" and not c["file"] for c in cases),
                      "files": sum(c["file"] for c in cases)},
           "base_ref": args.base_ref, "read_python_start_ms": round(read_start_ms, 1),
           "timed_cases": len(timed) if timed else None, "arms": {}}
    for name, arm in arms.items():
        # a model arm's time comes from the timing sample; a rule arm's from every output
        out["arms"][name] = summarise(cases, score_arm(cases, arm, rules_spans, rules_ms, llm, read_start_ms),
                                      timed if arm.get("llm") else None)
    for name in llm:
        out["arms"][f"4 llm alone:{name}"]["errors"] = sum(1 for v in llm[name].values() if v.get("error"))
    out["bar"] = {name: verdict(out["arms"]["0 base"], out["arms"][name], arm.get("target", "leak"))
                  for name, arm in arms.items() if name != "0 base"}
    out["bar"]["5a on 1b+all but 5a"] = verdict(out["arms"]["1b+all but 5a"], out["arms"]["1b+all"], "read")
    # Real traffic is mostly benign: if a gate sends a share g of outputs to the model, the p95 of all outputs is
    # the model's time on benign outputs at quantile 1 - 0.05/g (nothing waits for the model when g <= 5%).
    out["projection"] = {}
    for name in llm:
        neg_ms = [llm[name][c["id"]]["ms"] for c in cases if c["label"] == "neg" and not c["file"]
                  and c.get("tool") != "Read" and (timed is None or c["id"] in timed)]
        out["projection"][name] = {"benign_ms": {q: round(pct(neg_ms, q / 100)) for q in (50, 75, 90, 95)}}
        for share in args.gate_share or []:
            label, g = share.split("=")
            g = float(g)
            out["projection"][name][label] = {"share": g, "p95_ms": round(pct(neg_ms, 1 - 0.05 / g)) if g > 0.05 else 0}
    pre = [c for c in cases if not c["file"]]
    out["prefilter"] = {kind: {lbl: {"passed": sum(prefilter(c["text"], kind) for c in pre if c["label"] == lbl),
                                     "of": sum(c["label"] == lbl for c in pre)} for lbl in ("pos", "neg")}
                        for kind in ("words", "words+shape")}
    out["harness_peak_rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2**20, 1)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print_table(out)


FP_BAR = 2         # 0.5% of the 475 negatives, rounded down
LATENCY_BAR_MS = 100


def verdict(base, arm, target):
    """The bar: recall up on the arm's target against the base, no source down, at most FP_BAR negatives redacted
    beyond the base, added p95 within LATENCY_BAR_MS."""
    def rate(a):
        if target in a["recall"]:
            return a["recall"][target]["caught"] / a["recall"][target]["of"]
        caught, of = map(int, a["sources"].get(target, "0/1").split("/"))
        return caught / of
    caught = lambda a, src: int(a["sources"].get(src, "0/0").split("/")[0])
    lost = [src for src in base["sources"] if caught(arm, src) < caught(base, src)]
    fp_added = len(set(arm["negatives"]["ids"]) - set(base["negatives"]["ids"]))
    p95 = arm["added_ms"]["all"]["p95"]
    checks = {"recall_up": rate(arm) > rate(base), "no_source_down": not lost, "fp_ok": fp_added <= FP_BAR,
              "latency_ok": p95 <= LATENCY_BAR_MS}
    return {"target": target, "base_rate": round(rate(base), 4), "rate": round(rate(arm), 4), "sources_down": lost,
            "fp_added": fp_added, "p95_ms": p95, **checks, "passes": all(checks.values())}


def python_start_ms(runs=5):
    """What a Read hook that now needs Python pays to start it and load the rules (today's launcher skips Python
    for Read when injection checks are off)."""
    cmd = [sys.executable, "-c", f"import sys; sys.path.insert(0, {os.path.join(ROOT, 'scripts')!r}); import leaks"]
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        subprocess.run(cmd, check=True)
        times.append((time.perf_counter() - t) * 1000)
    return min(times)


def print_table(out):
    print(f"corpus: {out['corpus']}")
    print(f"{'arm':44} {'secret':>9} {'leak':>9} {'pii':>9} {'neg FP':>11} {'neg words':>9} "
          f"{'p50 ms':>8} {'p95 ms':>8}")
    for name, a in out["arms"].items():
        r = a["recall"]
        lat = a["added_ms"]["all"]
        print(f"{name:44} {r['secret']['rate']:>9.3f} {r['leak']['rate']:>9.3f} {r['pii']['rate']:>9.3f} "
              f"{a['negatives']['with_redaction']:>4}/{a['negatives']['of']:<6} {a['negatives']['words_over_redacted']:>9} "
              f"{lat['p50']:>8.2f} {lat['p95']:>8.2f}")
    print(f"prefilter passes: {out['prefilter']}; harness peak RSS {out['harness_peak_rss_mb']} MB")


# --- lookup cost -------------------------------------------------------------------------------------------------------
def lookup(_args):
    """Time an exact-match lookup of N learned values in outputs of a given size: a loop of `in`, and one regex."""
    r = random.Random(1)
    alphabet = string.ascii_letters + string.digits + "!#%&*?"
    filler = "".join(r.choice(string.ascii_letters + " \n") for _ in range(200_000))
    print(f"{'values':>7} {'output':>8} {'loop ms':>9} {'regex ms':>9} {'compile ms':>11} {'+encodings ms':>14}")
    rows = []
    for n in (10, 100, 1_000, 10_000):
        values = ["".join(r.choice(alphabet) for _ in range(r.randint(8, 20))) for _ in range(n)]
        t = time.perf_counter()
        rx = re.compile("|".join(map(re.escape, sorted(values, key=len, reverse=True))))
        compile_ms = (time.perf_counter() - t) * 1000
        for size in (1_000, 10_000, 100_000):
            text = filler[:size]
            _, loop_ms = median_ms(lambda s: [v for v in values if v in s], text, 5, best=True)
            _, rx_ms = median_ms(lambda s: rx.findall(s), text, 5, best=True)
            forms = set().union(*(variants(v) for v in values))
            _, enc_ms = median_ms(lambda s: known_value_spans(s, values, True, forms), text, 1 if n * size > 10**8 else 3,
                                  best=True)
            rows.append({"values": n, "output": size, "loop_ms": round(loop_ms, 3), "regex_ms": round(rx_ms, 3),
                         "compile_ms": round(compile_ms, 1), "encodings_ms": round(enc_ms, 3)})
            print(f"{n:>7} {size:>8} {loop_ms:>9.3f} {rx_ms:>9.3f} {compile_ms:>11.1f} {enc_ms:>14.3f}")
    if _args.out:
        with open(_args.out, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)


def passrate(args):
    """Share of real text files each prefilter passes: a stand-in for the share of real outputs that would wait for
    a model. Reads the files and prints counts only."""
    import glob
    listed = [l.strip() for f in args.list or [] for l in open(f, encoding="utf-8") if l.strip()]
    paths = sorted({p for g in args.glob or [] for p in glob.glob(os.path.expanduser(g), recursive=True)} | set(listed))
    paths = [p for p in paths if os.path.isfile(p)]
    random.Random(1).shuffle(paths)
    paths = paths[:args.limit]
    counts, sizes = {"words": 0, "words+shape": 0}, []
    for path in paths:
        try:
            text = open(path, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        sizes.append(len(text))
        for kind in counts:
            counts[kind] += prefilter(text, kind)
    n = len(sizes)
    print(f"files read: {n}; median size {int(statistics.median(sizes)) if n else 0} chars")
    for kind, k in counts.items():
        print(f"prefilter {kind}: {k}/{n} = {k / n:.1%}" if n else f"prefilter {kind}: no files")


def report(args):
    """Markdown tables of a score file: every arm's totals, then recall per source for the arms named."""
    out = json.load(open(args.results, encoding="utf-8"))
    neg_of = next(iter(out["arms"].values()))["negatives"]["of"]
    print(f"| Arm | Secret recall | Leak-shape recall | Personal data | Negatives redacted (of {neg_of}) "
          f"| Negative shapes hit | Words over-redacted (neg / pos) | Added ms p50 | p95 | p95 >=10KB |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for name, a in out["arms"].items():
        r, n, lat = a["recall"], a["negatives"], a["added_ms"]
        big = max((lat[b]["p95"] for b in ("10-100KB", ">=100KB") if b in lat), default=0)
        print(f"| {name} | {r['secret']['caught']}/{r['secret']['of']} ({r['secret']['rate']:.0%}) "
              f"| {r['leak']['caught']}/{r['leak']['of']} ({r['leak']['rate']:.0%}) "
              f"| {r['pii']['caught']}/{r['pii']['of']} ({r['pii']['rate']:.0%}) "
              f"| {n['with_redaction']} ({n['rate']:.1%}) | {len(a['negative_shapes_redacted'])} "
              f"| {n['words_over_redacted']} / {a['positives_words_over_redacted']} "
              f"| {lat['all']['p50']:.2f} | {lat['all']['p95']:.2f} | {big:.0f} |")
    if "bar" in out:
        print("\n| Arm | Target | Recall base -> arm | Sources down | Negatives added | p95 ms | Passes |")
        print("|---|---|---|---|---|---|---|")
        for name, v in out["bar"].items():
            print(f"| {name} | {v['target']} | {v['base_rate']:.0%} -> {v['rate']:.0%} "
                  f"| {', '.join(v['sources_down']) or '-'} | {v['fp_added']} | {v['p95_ms']:.2f} "
                  f"| {'yes' if v['passes'] else 'no'} |")
    arms = [a for a in args.arm or [] if a in out["arms"]]
    if arms:
        sources = sorted({k for a in arms for k in out["arms"][a]["sources"]})
        print("\n| Source | " + " | ".join(arms) + " |")
        print("|---|" + "---|" * len(arms))
        for src in sources:
            print(f"| {src} | " + " | ".join(out["arms"][a]["sources"].get(src, "-") for a in arms) + " |")


def sample(args):
    """A timing sample: n outputs at random under 50 KB, plus one benign and one secret-holding output of each size
    from 50 KB up, written as a corpus file to time every model on under the same conditions."""
    cases = [json.loads(l) for l in open(args.corpus, encoding="utf-8")]
    outputs = [c for c in cases if not c["file"] and c.get("tool") != "Read"]
    small = [c for c in outputs if len(c["text"]) < 50_000]
    big = {}
    for c in outputs:
        if len(c["text"]) >= 50_000:
            big.setdefault((c["shape"], c["label"]), c)
    picked = random.Random(args.seed).sample(small, args.n) + list(big.values())
    with open(args.out, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(c, ensure_ascii=False) + "\n" for c in sorted(picked, key=lambda c: c["id"]))
    print(f"{len(picked)} cases -> {args.out}")


# --- the real hook (scripts/guard.py), arm by arm ----------------------------------------------------------------------
# The arms the real hook is measured with, each on top of 1b, in the prototypes' terms: score runs them as prototypes,
# real switches the same parts of scripts/guard.py on and off.
_EVERY = {"learn": True, "files": True, "encodings": True, "pii": True, "hashes": True, "name_value": True, "bare": True}
REAL_ARMS = {
    "2 learn": {"learn": True}, "3 files": {"files": True}, "2+3 learn+files": {"learn": True, "files": True},
    "5a read outside-written": {"read": "outside-writes", "target": "read"},
    "6 learn+encodings": {"learn": True, "encodings": True, "target": "encoding"},
    "7 personal data": {"pii": True, "target": "pii"}, "8 password hashes": {"hashes": True, "target": "hash"},
    "9 json name/value": {"name_value": True, "target": "name-value"},
    "10 bare values": {"bare": True, "target": "bare-value"},
    "all but 5a": dict(_EVERY), "all": {**_EVERY, "read": "outside-writes"},
}
REAL_BASE = "0 base (table rule and every arm off)"


def _hook():
    """scripts/guard.py and the modules it uses, imported as the hook imports them."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import guard
    import keychain
    import leaks
    return guard, keychain, leaks


def _switched(guard, leaks, arm, state, keychain_path, last_files):
    """Patches that leave on only what arm names; arm None also turns the table-column rule off (arm 0)."""
    from unittest import mock
    on = arm or {}
    learning = on.get("learn") or on.get("files")
    real_files, real_remember = guard.written_file_values, guard.remember_values

    def files(paths, rules):
        last_files[:] = real_files(paths, rules)
        return list(last_files)

    def remember(session, learned, values, known):
        if not on.get("learn"):   # +files alone learns from saved files only
            values = [v for v in values if v in set(last_files)]
        real_remember(session, learned, values, known)

    patches = [mock.patch.object(guard, "LEARNED", os.path.join(state, "learned")),
               mock.patch.object(guard, "OUTSIDE_WRITES", os.path.join(state, "outside-writes")),
               mock.patch.object(guard, "LEARNED_KEYCHAIN", keychain_path),
               mock.patch.object(guard, "written_file_values", files if on.get("files") else lambda p, r: []),
               mock.patch.object(guard, "remember_values", remember if learning else lambda *a: None)]
    if not learning:
        patches.append(mock.patch.object(guard, "learned_values", lambda s: []))
    if not on.get("read"):
        patches.append(mock.patch.object(guard, "read_written_by_outside", lambda e: False))
    if not on.get("encodings"):
        patches += [mock.patch.object(leaks, "variants", lambda v: {v}),
                    mock.patch.object(leaks, "split_known", lambda t, k: [])]
    if not on.get("pii"):
        patches.append(mock.patch.object(leaks, "personal_data", lambda t: []))
    if not on.get("bare"):
        patches.append(mock.patch.object(leaks, "bare_values", lambda c, t: []))
    if arm is None:
        patches.append(mock.patch.object(leaks, "table_secrets", lambda t: []))
    return patches


def run_real(guard, leaks, cases, paths, arm, keychain_path, work):
    """One pass of the real PostToolUse hook over every session in order, from fresh state; per case (spans, ms)."""
    import tempfile
    on = arm or {}
    output_patterns = leaks.compile_patterns([p for p in leaks.OUTPUT_PATTERNS
                                              if on.get("hashes" if p[0] == "password-hash" else "name_value")])
    cfg = guard.default_config()
    cfg["injection_checks"] = False   # the user's setting; injection costs every arm the same
    state, last_files, results = tempfile.mkdtemp(dir=work), [], {}
    patches = _switched(guard, leaks, arm, state, keychain_path, last_files)
    for patch in patches:
        patch.start()
    leaks.known_forms.cache_clear()
    try:
        for steps in sessions(cases):
            for case in steps:
                cid, text, session = case["id"], case["text"], case["session"]
                bash = {"stdout": text, "stderr": "", "interrupted": False}
                if case["file"]:   # what a fetch command saved without printing it
                    event = {"tool_name": "Bash", "tool_response": {**bash, "stdout": ""},
                             "tool_input": {"command": f"curl -s -o {paths[cid]} https://example.com/{cid}"}}
                elif case.get("tool") == "Read":
                    if case.get("outside_write"):
                        guard.remember_writes(session, [paths[cid]])   # the earlier call that saved it
                    lines = text.count("\n") + 1
                    event = {"tool_name": "Read", "tool_input": {"file_path": paths[cid]},
                             "tool_response": {"type": "text", "file": {"filePath": paths[cid], "content": text,
                                                                        "numLines": lines, "startLine": 1,
                                                                        "totalLines": lines}}}
                else:
                    event = {"tool_name": "Bash", "tool_input": {"command": case.get("command") or "true"},
                             "tool_response": bash}
                event.update(session_id=session, cwd=os.path.dirname(paths.get(cid) or work))
                rules = guard.build_rules(cfg, [])
                rules.output_patterns = output_patterns
                last_files.clear()
                t = time.perf_counter()
                result = guard.on_output(event, rules)
                ms = (time.perf_counter() - t) * 1000
                updated = ((result or {}).get("hookSpecificOutput") or {}).get("updatedToolOutput")
                shown = text if not updated else (updated["file"]["content"] if case.get("tool") == "Read"
                                                  else updated["stdout"])
                results[cid] = ([] if case["file"] else spans_from_redacted(text, shown), ms)
    finally:
        for patch in reversed(patches):
            patch.stop()
        leaks.known_forms.cache_clear()
    return results


def _throwaway_keychain(path):
    import keychain
    for args in (["create-keychain", "-p", "bench", path], ["unlock-keychain", "-p", "bench", path],
                 ["set-keychain-settings", path]):   # the last: no lock while the run lasts
        subprocess.run([keychain.SECURITY, *args], check=True, capture_output=True)


def real(args):
    """Score the real hook on the corpus: recall, negatives redacted and added time per arm, as score does for the
    prototypes. Every value is the corpus's fake one, and stays in a throwaway folder and keychain under --work."""
    import shutil
    import tempfile
    guard, keychain, leaks = _hook()
    cases = [json.loads(l) for l in open(args.corpus, encoding="utf-8")]
    work = tempfile.mkdtemp(prefix="guard-real-", dir=args.work)
    keychain_path = os.path.join(work, "learned.keychain-db")
    try:
        _throwaway_keychain(keychain_path)
        paths = {}
        os.makedirs(os.path.join(work, "files"))
        for c in cases:
            if c["file"] or c.get("tool") == "Read":
                paths[c["id"]] = os.path.join(work, "files", c["id"] + ".txt")
                with open(paths[c["id"]], "w", encoding="utf-8") as f:
                    f.write(c["text"])
        arms = {REAL_BASE: None, "1b": {}, **{f"1b+{k}": v for k, v in REAL_ARMS.items()}}
        runs = {}
        for name, arm in arms.items():
            passes = [run_real(guard, leaks, cases, paths, arm, keychain_path, work) for _ in range(args.passes)]
            runs[name] = {cid: (passes[0][cid][0], min(p[cid][1] for p in passes)) for cid in passes[0]}
            print(f"{name}: done", flush=True)
    finally:
        subprocess.run([keychain.SECURITY, "delete-keychain", keychain_path], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    base_ms = {cid: ms for cid, (_, ms) in runs[REAL_BASE].items()}
    out = {"corpus": len(cases), "passes": args.passes, "load_average": [round(x, 1) for x in os.getloadavg()],
           "hook_ms_base": {q: round(pct(list(base_ms.values()), q / 100), 2) for q in (50, 95)}, "arms": {}}
    for name, run in runs.items():
        out["arms"][name] = summarise(cases, {cid: (spans, ms - base_ms[cid]) for cid, (spans, ms) in run.items()})
    targets = {f"1b+{k}": v.get("target", "leak") for k, v in REAL_ARMS.items()}
    out["bar"] = {name: verdict(out["arms"][REAL_BASE], out["arms"][name], targets.get(name, "leak"))
                  for name in arms if name != REAL_BASE}
    out["bar"]["5a on 1b+all but 5a"] = verdict(out["arms"]["1b+all but 5a"], out["arms"]["1b+all"], "read")
    if args.prototype:
        proto = json.load(open(args.prototype, encoding="utf-8"))
        names = {REAL_BASE: "0 base", "1b": "1b table column, identifiers skipped"}
        out["prototype"] = {name: proto["arms"].get(names.get(name, name)) for name in arms}
        out["prototype_bar"] = proto.get("bar", {}).get("5a on 1b+all but 5a")
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    compare(out)


def compare(out):
    """Real against prototype, per arm: recall on the arm's target, secret recall, negatives redacted, added p95."""
    targets = {f"1b+{k}": v.get("target", "leak") for k, v in REAL_ARMS.items()}

    def cells(a, target):
        if a is None:
            return "-", "-", "-", "-"
        r = a["recall"]
        t = (f"{r[target]['caught']}/{r[target]['of']}" if target in r else a["sources"].get(target, "0/0"))
        return t, f"{r['secret']['caught']}/{r['secret']['of']}", str(a["negatives"]["with_redaction"]), \
            f"{a['added_ms']['all']['p95']:.2f}"
    print("| Arm | Target | Target recall real / proto | Secrets real / proto | Negatives redacted real / proto "
          "| Added p95 ms real / proto | Bar (real) |")
    print("|---|---|---|---|---|---|---|")
    for name, a in out["arms"].items():
        target = targets.get(name, "leak")
        real_c, proto_c = cells(a, target), cells((out.get("prototype") or {}).get(name), target)
        bar = out["bar"].get(name)
        print(f"| {name} | {target} | {real_c[0]} / {proto_c[0]} | {real_c[1]} / {proto_c[1]} | {real_c[2]} / "
              f"{proto_c[2]} | {real_c[3]} / {proto_c[3]} | {'-' if bar is None else 'yes' if bar['passes'] else 'no'} |")
    v = out["bar"]["5a on 1b+all but 5a"]
    print(f"\n5a on top of 1b and every other arm: read {v['base_rate']:.0%} -> {v['rate']:.0%}, "
          f"negatives added {v['fp_added']}, p95 {v['p95_ms']:.2f} ms, passes: {v['passes']}")


def learned(args):
    """Time the hook's learned-value list in a throwaway keychain as it grows to its cap (one read, one write), the
    known-values path for comparison (one keychain item per value, as credential_manager_filters reads them), and the
    output rules with that many learned values at each output size. Fake values only."""
    import shutil
    import tempfile
    from unittest import mock
    guard, keychain, leaks = _hook()
    work = tempfile.mkdtemp(prefix="guard-learned-", dir=args.work)
    path = os.path.join(work, "learned.keychain-db")
    r = random.Random(1)
    alphabet = string.ascii_letters + string.digits + "!#%&*?"
    fake = ["".join(r.choice(alphabet) for _ in range(r.randint(8, 20))) for _ in range(300)]
    out = {"load_average": [round(x, 1) for x in os.getloadavg()], "list": [], "per_item": [], "rules": []}
    try:
        _throwaway_keychain(path)
        with mock.patch.object(guard, "LEARNED", os.path.join(work, "learned")), \
                mock.patch.object(guard, "LEARNED_KEYCHAIN", path):
            for n in (1, 10, 25, 50, 100, 200, 300):
                guard.remember_values("bench", guard.learned_values("bench"), fake[:n], [])
                kept = guard.learned_values("bench")
                stored = json.dumps(kept)
                _, write_ms = median_ms(lambda s: keychain.write_item(guard.LEARNED_SERVICE, "bench", s, path),
                                        stored, 5, True)
                _, read_ms = median_ms(lambda s: guard.learned_values(s), "bench", 9, True)
                out["list"].append({"offered": n, "kept": len(kept), "bytes": len(stored), "read_ms": round(read_ms, 1),
                                    "write_ms": round(write_ms, 1)})
            for n in (10, 38, 100):   # one item per value under a filter, read as known values are today
                existing = len(keychain.secret_values("bench-known/*", path))
                for i in range(existing, n):
                    keychain.write_item(f"bench-known/{i:03d}", "u", fake[i], path)
                _, ms = median_ms(lambda f: keychain.secret_values(f, path), "bench-known/*", 5, True)
                out["per_item"].append({"items": n, "read_ms": round(ms, 1)})
        patterns = leaks.compile_patterns(leaks.OUTPUT_PATTERNS)
        filler = "".join(r.choice(string.ascii_letters + " \n|*`<>") for _ in range(100_000))
        for n in (0, 10, 50, 100):
            for size in (1_000, 10_000, 100_000):
                leaks.known_forms.cache_clear()
                _, ms = median_ms(lambda t: leaks.redact_output(t, fake[:n], patterns, "printenv API_TOKEN"),
                                  filler[:size], 5, True)
                out["rules"].append({"values": n, "output": size, "ms": round(ms, 2)})
    finally:
        subprocess.run([keychain.SECURITY, "delete-keychain", path], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
    print("| Values offered | Kept | Bytes | Read ms | Write ms |\n|---|---|---|---|---|")
    for row in out["list"]:
        print(f"| {row['offered']} | {row['kept']} | {row['bytes']} | {row['read_ms']} | {row['write_ms']} |")
    print("\n| Items, one per value | Read ms |\n|---|---|")
    for row in out["per_item"]:
        print(f"| {row['items']} | {row['read_ms']} |")
    print("\n| Learned values | Output | Output rules ms |\n|---|---|---|")
    for row in out["rules"]:
        print(f"| {row['values']} | {row['output'] // 1000} KB | {row['ms']} |")


def _transcript_calls(path):
    """(event, size) for each tool call in a Claude Code transcript that has a result, as PostToolUse gets it."""
    uses = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            content = (row.get("message") or {}).get("content")
            if not isinstance(content, list):
                continue
            for item in content:
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "tool_use":
                    uses[item.get("id")] = (item.get("name") or "", item.get("input") or {})
                elif item.get("type") == "tool_result" and item.get("tool_use_id") in uses:
                    name, data = uses.pop(item["tool_use_id"])
                    response = row.get("toolUseResult")
                    if response is None:
                        body = item.get("content")
                        response = body if isinstance(body, str) else "\n".join(
                            b.get("text", "") for b in body or [] if isinstance(b, dict))
                    yield {"tool_name": name, "tool_input": data, "tool_response": response,
                           "session_id": row.get("sessionId"), "cwd": row.get("cwd")}


def _email_shape(address):
    local = address.split("@")[0].lower()
    return ("git-ssh" if local == "git" else "bot" if re.search(r"no-?reply|bot|notification", local) else "person-like")


def replay(args):
    """Replay real tool outputs through the output hook, old rules (arm 0) against new (every arm), in this process.
    Learned values and the outside-writes list stay in memory and a throwaway folder: nothing reaches the keychain.
    Prints and writes counts, sizes, shapes and times only, never a value or a text."""
    import collections
    import contextlib
    import tempfile
    from unittest import mock
    guard, keychain, leaks = _hook()
    transcripts = sorted({p for root in args.paths for p in (
        [root] if os.path.isfile(root) else
        [os.path.join(d, n) for d, _, ns in os.walk(root) for n in ns if n.endswith(".jsonl")])},
        key=os.path.getmtime, reverse=True)
    since = time.time() - args.days * 86400
    transcripts = [p for p in transcripts if os.path.getmtime(p) >= since]
    cfg = guard.default_config()
    cfg["injection_checks"] = False
    store = {}

    def remember(session, learned_, values, known):
        new = [v for v in dict.fromkeys(v.strip() for v in values) if v not in set(learned_) | set(known)
               and leaks.learnable(v)]
        if new:
            store[session] = (learned_ + new)[-100:]
            remember.wrote = True

    def refuse(*a, **k):
        raise AssertionError("the replay never touches the keychain")
    arm1 = load_leaks("bb991a2")
    name_value = leaks.compile_patterns([leaks.OUTPUT_PATTERNS[1]])
    counts, shapes, sizes = collections.Counter(), collections.Counter(), collections.Counter()
    added, old_ms, new_ms = [], [], []
    tools = collections.Counter()
    with tempfile.TemporaryDirectory(prefix="guard-replay-") as state, contextlib.ExitStack() as stack:
        for patch in (mock.patch.object(guard, "LEARNED", os.path.join(state, "learned")),
                      mock.patch.object(guard, "OUTSIDE_WRITES", os.path.join(state, "outside-writes")),
                      mock.patch.object(guard, "learned_values", lambda s: list(store.get(s, []))),
                      mock.patch.object(guard, "remember_values", remember),
                      mock.patch.multiple(keychain, read_item=refuse, write_item=refuse, delete_item=refuse)):
            stack.enter_context(patch)
        n = 0
        for path in transcripts:
            for event in _transcript_calls(path):
                if n >= args.limit:
                    break
                tool = event["tool_name"]
                if not re.fullmatch(r"Bash|PowerShell|WebFetch|WebSearch|Grep|REPL|Read|mcp__.*", tool) \
                        or event["tool_response"] in (None, "", {}, []):
                    continue   # the output hooks' matchers (hooks/hooks.json) never take these
                n += 1
                tools[tool if not tool.startswith("mcp__") else "mcp"] += 1
                texts = guard.strings(event["tool_response"])
                size = sum(map(len, texts))
                sizes[size_bucket(size)] += 1
                command = (event.get("tool_input") or {}).get("command", "") if tool in guard.SHELLS else ""
                # the new rules, one by one, on what the tool printed
                hit = collections.Counter()
                for s in texts:
                    for kind, a, b in leaks.personal_data(s):
                        hit[kind] += 1
                        hunk = re.search(r"@@[^\n]*$", s[max(0, a - 40):a])
                        shapes[f"{kind}:" + (_email_shape(s[a:b]) if kind == "email" else
                                             "diff-hunk" if hunk else "other")] += 1
                    hit["password-hash"] += len(re.findall(leaks.PASSWORD_HASH, s))
                    _, kinds = leaks.redact(s, [], name_value)
                    _, base_kinds = leaks.redact(s, [], leaks.DEFAULT)
                    hit["json-name-value"] += max(0, len(kinds) - len(base_kinds))
                    hit["printed-secret"] += len(leaks.bare_values(command, s))
                    hit["table-1"] += len(arm1.table_secrets(s))
                    hit["table-1b"] += len(leaks.table_secrets(s))
                for k, v in hit.items():
                    if v:
                        counts[k] += 1
                had_learned = bool(store.get(event.get("session_id")))
                if tool == "Read" and guard.read_written_by_outside(event):
                    counts["read-of-saved-file"] += 1   # Python now starts for it, injection checks on or off
                remember.wrote = False
                times = {}
                for label, base in (("old", True), ("new", False)):
                    switches = []
                    if base:
                        switches = [mock.patch.object(leaks, "table_secrets", lambda t: []),
                                    mock.patch.object(leaks, "personal_data", lambda t: []),
                                    mock.patch.object(leaks, "bare_values", lambda c, t: []),
                                    mock.patch.object(leaks, "variants", lambda v: {v}),
                                    mock.patch.object(leaks, "split_known", lambda t, k: []),
                                    mock.patch.object(guard, "learned_values", lambda s: []),
                                    mock.patch.object(guard, "remember_values", lambda *a: None),
                                    mock.patch.object(guard, "written_file_values", lambda p, r: []),
                                    mock.patch.object(guard, "read_written_by_outside", lambda e: False)]
                    for sw in switches:
                        sw.start()
                    leaks.known_forms.cache_clear()
                    best, wrote = None, False
                    for _ in range(args.runs):   # the new rules learn on the first run; it says if they wrote
                        rules = guard.build_rules(cfg, [])
                        if base:
                            rules.output_patterns = rules.patterns
                        t = time.perf_counter()
                        result = guard.on_output(dict(event), rules)
                        ms = (time.perf_counter() - t) * 1000
                        best = ms if best is None else min(best, ms)
                        wrote = wrote or remember.wrote
                        remember.wrote = False
                    remember.wrote = wrote
                    for sw in reversed(switches):
                        sw.stop()
                    times[label] = best
                    if not base:
                        kinds = ((result or {}).get("hookSpecificOutput") or {}).get("additionalContext", "")
                        if "known-secret" in kinds:
                            counts["learned-or-encoded"] += 1
                        if tool == "Read" and ((result or {}).get("hookSpecificOutput") or {}).get("updatedToolOutput"):
                            counts["read-rewritten"] += 1
                old_ms.append(times["old"])
                new_ms.append(times["new"])
                keychain_ms = (args.read_ms if had_learned else 0) + (args.write_ms if remember.wrote else 0)
                counts["keychain-read"] += had_learned
                counts["keychain-write"] += remember.wrote
                added.append(times["new"] - times["old"] + keychain_ms)
            if n >= args.limit:
                break
    out = {"transcripts": len(transcripts), "days": args.days, "outputs": n, "tools": dict(tools.most_common()),
           "sizes": dict(sizes), "outputs_hit": dict(counts.most_common()), "shapes": dict(shapes.most_common()),
           "old_ms": {q: round(pct(old_ms, q / 100), 2) for q in (50, 95, 99)},
           "new_ms": {q: round(pct(new_ms, q / 100), 2) for q in (50, 95, 99)},
           "added_ms_with_keychain": {q: round(pct(added, q / 100), 2) for q in (50, 95, 99)},
           "keychain_ms_assumed": {"read": args.read_ms, "write": args.write_ms},
           "load_average": [round(x, 1) for x in os.getloadavg()]}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("llm")
    p.add_argument("--corpus", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("score")
    p.add_argument("--corpus", required=True)
    p.add_argument("--base-ref", required=True, help="git ref of the guard as installed, e.g. the release tag")
    p.add_argument("--rules-ref", help="git ref of arm 1, the table-column rule as first committed (bb991a2); "
                                       "default the working tree")
    p.add_argument("--llm", action="append", help="a model name saved by the llm command; repeat for more")
    p.add_argument("--llm-dir")
    p.add_argument("--gate-share", action="append", help="label=share of real outputs a gate sends to the model")
    p.add_argument("--timing-dir", help="re-timed model runs on a timing sample (the sample command); latency then "
                                        "comes from the sample only")
    p.add_argument("--out", required=True)
    p = sub.add_parser("passrate")
    p.add_argument("--glob", action="append", help="files to read; ** works")
    p.add_argument("--list", action="append", help="a file listing paths to read, one per line")
    p.add_argument("--limit", type=int, default=3000)
    p = sub.add_parser("report")
    p.add_argument("--results", required=True)
    p.add_argument("--arm", action="append", help="an arm to show recall per source for; repeat for more")
    p = sub.add_parser("sample")
    p.add_argument("--corpus", required=True)
    p.add_argument("--n", type=int, default=120)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", required=True)
    p = sub.add_parser("lookup")
    p.add_argument("--out")
    p = sub.add_parser("real")
    p.add_argument("--corpus", required=True)
    p.add_argument("--work", required=True, help="folder for the throwaway keychain and the files, removed after")
    p.add_argument("--out", required=True)
    p.add_argument("--prototype", help="a score file to set the prototypes' numbers beside the real hook's")
    p.add_argument("--passes", type=int, default=3, help="runs per arm; time is each output's fastest")
    p = sub.add_parser("learned")
    p.add_argument("--work", required=True, help="folder for the throwaway keychain, removed after")
    p.add_argument("--out")
    p = sub.add_parser("replay")
    p.add_argument("paths", nargs="+", help="transcripts, or folders searched for *.jsonl")
    p.add_argument("--out", required=True)
    p.add_argument("--days", type=float, default=7, help="only transcripts written in this many days")
    p.add_argument("--limit", type=int, default=20000, help="outputs to replay, newest transcripts first")
    p.add_argument("--runs", type=int, default=3, help="timed runs of the old rules per output; the fastest counts")
    p.add_argument("--read-ms", type=float, default=12, help="the learned list's keychain read (the learned command)")
    p.add_argument("--write-ms", type=float, default=20, help="its keychain write")
    args = ap.parse_args(argv)
    if args.cmd == "llm":
        url = args.url.rstrip("/")
        if not re.match(r"^http://(?:127\.0\.0\.1|localhost)(?::\d+)?$", url):
            sys.exit("llm: the model server must listen on this machine (127.0.0.1)")
        run_llm([json.loads(l) for l in open(args.corpus, encoding="utf-8")], args.name, url, args.out)
    elif args.cmd == "score":
        score(args)
    elif args.cmd == "passrate":
        passrate(args)
    elif args.cmd == "report":
        report(args)
    elif args.cmd == "sample":
        sample(args)
    elif args.cmd == "real":
        real(args)
    elif args.cmd == "learned":
        learned(args)
    elif args.cmd == "replay":
        replay(args)
    else:
        lookup(args)


if __name__ == "__main__":
    main()
