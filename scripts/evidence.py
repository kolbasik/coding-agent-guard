"""Evidence that a password-shaped value is a name, not a secret, read without the value ever being printed.

A secret-name rule reads where a value sits, not what it is, so `credentials: /auth/sign-in` is blocked like a
password. Two things tell such a value apart: its shape (a path or a code name built only of dictionary words, no
digits) and other repos' tracked source using it on a line no rule flags. A real secret is neither: across the
secret bench's 328 real-secret matches none has that shape, and a password copied into source sits under a name a
rule reads there. Test, fixture and bench files never count, since they hold fake passwords on purpose, and one
repo is not enough, so a single stray copy proves nothing.
"""
import functools
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as WaitTimeout   # the builtin TimeoutError only from Python 3.11

DICTIONARY = "/usr/share/dict/words"
# Short words code names are built of that a dictionary lacks.
CODE_WORDS = frozenset({"api", "auth", "oauth", "id", "ids", "url", "uri", "db", "sql", "app", "env", "config", "cfg",
                        "json", "http", "https", "www", "admin", "login", "logout", "signin", "signout", "init",
                        "util", "utils", "lib", "src", "dev", "prod", "ref", "refs", "repo", "ui", "ux"})
STOP_WORDS = frozenset({"the", "a", "an", "see", "in", "from", "of", "to", "is", "and", "via", "for", "with", "not",
                        "no", "on", "by", "it", "its", "are", "was", "be", "or", "at"})
SOURCE = ("*.ts", "*.tsx", "*.js", "*.mjs", "*.cjs", "*.cs", "*.py", "*.ps1", "*.psm1", "*.sh", "*.zsh", "*.go",
          "*.java", "*.kt", "*.yml", "*.yaml", "*.json", "*.tf", "*.xml", "*.config", "*.sql", "*.html", "*.vue")
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|specs?|__tests__|fixtures?|bench|mocks?|e2e|test-?data)(?:/|$)"
                       r"|\.(?:spec|test)\.", re.I)
MIN_REPOS = 2


@functools.lru_cache(maxsize=None)
def words():
    """Lower-case dictionary words of three letters or more; empty without a dictionary, so no value is a name."""
    try:
        with open(DICTIONARY, encoding="utf-8", errors="replace") as f:
            return frozenset(w.strip().lower() for w in f if len(w.strip()) >= 3)
    except OSError:
        return frozenset()


def core(value):
    """The value without the quotes, backticks, brackets and trailing punctuation prose puts around it."""
    return re.sub(r"^[\s`'\"*(\[]+|[\s`'\",.;:*)\]]+$", "", value)


def _word(part, vocabulary):
    return part in vocabulary or part in CODE_WORDS or (part.endswith("s") and part[:-1] in vocabulary) \
        or (part.endswith("es") and part[:-2] in vocabulary)


def shape(value):
    """masked, placeholder, prose, path, name or opaque. Only path and name are ever cleared by code evidence."""
    c = core(value)
    if not c or re.fullmatch(r"[*xX•.\-_ ]{3,}", c) or c.startswith("[REDACTED"):
        return "masked"
    if re.fullmatch(r"<[^<>]+>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{\{.+\}\}|%[A-Za-z_]+%|\$\(.+\)", c):
        return "placeholder"
    if len(c.split()) >= 3 and any(w.lower() in STOP_WORDS for w in c.split()):
        return "prose"
    vocabulary = words()
    parts = [p.lower() for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+", c)]
    wordy = lambda ps: len(ps) >= 2 and all(_word(p, vocabulary) for p in ps)
    if " " not in c and "/" in c and wordy([p for p in parts if not re.fullmatch(r"v|[0-9]+", p)]) \
            and all(re.fullmatch(r"[A-Za-z._~-]*|v[0-9]+|\{[A-Za-z_]+\}|:[A-Za-z_]+", s) for s in c.split("/")):
        return "path"
    if " " not in c and re.fullmatch(r"[A-Za-z_][A-Za-z_.-]*", c) and wordy(parts):
        return "name"
    return "opaque"


def repos(root, depth=2):
    """The git repos at root and up to depth folders below it, without descending into one."""
    found, level = [], [root]
    for _ in range(depth + 1):
        nxt = []
        for folder in level:
            if os.path.exists(os.path.join(folder, ".git")):
                found.append(folder)
                if folder != root:
                    continue
            try:
                nxt += [e.path for e in os.scandir(folder) if e.is_dir() and not e.name.startswith(".")]
            except OSError:
                pass
        level = nxt
    return sorted(found)


def toplevel(path):
    out = subprocess.run(["git", "-C", path, "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return os.path.realpath(out.stdout.strip()) if out.returncode == 0 and out.stdout.strip() else os.path.realpath(path)


def _hit(repo, needle, flagged, timeout):
    """The first non-test source file in repo whose line holds needle and is not flagged; None when there is none."""
    try:
        out = subprocess.run(["git", "-C", repo, "grep", "-n", "-I", "-F", "-e", needle, "--", *SOURCE],
                             capture_output=True, text=True, errors="replace", timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return None
    for line in out.splitlines():
        path, _, rest = line.partition(":")
        text = rest.partition(":")[2]
        if not TEST_PATH.search(path) and not flagged(text, needle):
            return path
    return None


def used_unflagged(value, root, skip=(), flagged=lambda line, needle: False, timeout=5.0):
    """[(repo, file)], one per repo, of tracked non-test source in the repos under root, those in skip left out, that
    uses the value on a line flagged() passes; empty unless MIN_REPOS repos do, or when the search runs past timeout
    seconds. Only for a value whose shape is path or name."""
    needle = core(value)
    if shape(value) not in ("path", "name") or len(needle) < 6:
        return []
    skipped = {os.path.realpath(s) for s in skip}
    targets = [r for r in repos(root) if os.path.realpath(r) not in skipped]
    hits = []
    pool = ThreadPoolExecutor(max_workers=8)
    futures = {pool.submit(_hit, r, needle, flagged, timeout): r for r in targets}
    try:
        for f in as_completed(futures, timeout=timeout):
            path = f.result()
            if path:
                hits.append((os.path.relpath(futures[f], root), path))
    except WaitTimeout:
        return []
    finally:
        pool.shutdown(wait=False, cancel_futures=True)   # a grep still running ends at its own timeout
    return sorted(hits) if len(hits) >= MIN_REPOS else []
