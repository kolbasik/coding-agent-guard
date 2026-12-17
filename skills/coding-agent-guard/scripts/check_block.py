#!/usr/bin/env python3
"""After a "coding-agent-guard: blocked, this call would send ..." denial: is each value it blocked a real secret?

  check_block.py --command '<the denied command>' [--cwd DIR] [--model FILE.gguf | --server URL | --no-model]

Rebuilds what the command would send, as the hook does now, and for each value a rule blocks prints where it is,
its rule, key name, length and shape, and a verdict, never the value or its line:

  SECRET          it equals a stored secret, or an exact-format rule (a token, a key, a personal ID) matched it
  FALSE POSITIVE  a mask or placeholder; a path or code name that tracked source in two other repos uses where no
                  rule flags it (scripts/evidence.py); or the secret judge's local model is sure it is a note
  UNSURE          none of these: treat it as a secret

The model is the secret judge's (scripts/secret_judge.py: its prompt and threshold) run by llama.cpp's llama-server on
127.0.0.1, started here when --server names none and stopped at the end. Exit code 0 when every value is a false
positive, 1 when any is not, 2 when the command sends nothing a rule blocks.
"""
import argparse
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import evidence  # noqa: E402
import guard  # noqa: E402
import leaks  # noqa: E402
import secret_judge  # noqa: E402

DEFAULT_MODEL = os.path.join(os.path.expanduser("~"), ".cache", "coding-agent-guard", "models",
                             "Qwen3.5-4B-Q4_K_M.gguf")
FETCH = ("python3 scripts/fetch_model.py ggml-org/Qwen3.5-4B-GGUF ~/.cache/coding-agent-guard/models "
         "Qwen3.5-4B-Q4_K_M.gguf --revision 8d43d974efc48399cb58957ad49c8b26bf5a109c")


def p_yes(item, url):
    """The secret judge's question to a llama-server: the share of yes in its yes/no first token, and their mass."""
    question = (f"Key: {item['key'] or '(none)'}\nValue: {item['value']}\nText around it: {item['context']}\n\n"
                "Could the value be the secret itself?")
    body = {"messages": [{"role": "system", "content": secret_judge.PROMPT}, {"role": "user", "content": question}],
            "max_tokens": 1, "temperature": 0, "logprobs": True, "top_logprobs": 20,
            "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request(url.rstrip("/") + "/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        top = json.load(r)["choices"][0]["logprobs"]["content"][0]["top_logprobs"]
    share = lambda answers: sum(math.exp(t["logprob"]) for t in top if t["token"].strip() in answers)
    yes, no = share({"yes", "Yes"}), share({"no", "No"})
    return (yes / (yes + no) if yes + no else 1.0), yes + no


def start_server(model):
    """A llama-server on a free loopback port, or (None, why) when it cannot start."""
    binary = shutil.which("llama-server")
    if not binary:
        return None, "no llama-server on PATH (llama.cpp)"
    if not os.path.isfile(model):
        return None, f"no model at {model}; fetch it with: {FETCH}"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([binary, "-m", model, "--host", "127.0.0.1", "--port", str(port), "-c", "2048",
                             "-ngl", "99", "--jinja", "--no-webui"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(90):
        try:
            with urllib.request.urlopen(url + "/health", timeout=1) as r:
                if json.load(r).get("status") == "ok":
                    return (proc, url), None
        except Exception:
            pass
        if proc.poll() is not None:
            return None, "llama-server exited while loading the model"
        time.sleep(1)
    proc.terminate()
    return None, "llama-server did not load the model in 90 s"


def locate(value, repos):
    """'commit <sha> (<subject>), <file>' or 'staged <file>' for the first unpushed commit or staged change in repos
    that adds value; None when only the command line carries it."""
    git = lambda repo, *a: subprocess.run(["git", "-C", repo, *a, "--no-color", "-U0"], capture_output=True,
                                          text=True, errors="replace").stdout
    for repo in repos:
        log = git(repo, "log", "-p", "--format=@@commit %h %s", "HEAD", "--not", "--remotes")
        staged = git(repo, "diff", "--cached")
        for text, prefix in ((log, None), (staged, "staged")):
            where, file = prefix, None
            for line in text.splitlines():
                if line.startswith("@@commit "):
                    where = "commit " + line[len("@@commit "):].replace(" ", " (", 1)[:70] + ")"
                elif line.startswith("+++ b/"):
                    file = line[6:]
                elif line.startswith("+") and value in line:
                    return f"{os.path.basename(repo)}: {where}, {file}"
    return None


def verdict(item, rules, root, sending, url):
    """(verdict, why, shape, model yes or None) for one candidate."""
    value = item["value"]
    shape = evidence.shape(value)
    if any(k and (value == k or (len(k) >= 6 and k in value)) for k in rules.known):
        return "SECRET", "equals a stored secret", shape, None

    def flagged(line, needle):
        found = []
        leaks.redact(line, rules.known, rules.patterns, values=found)
        return any(needle in v or v in needle for v in found)

    p = mass = None
    if url and len(value) <= secret_judge.MAX_VALUE:
        p, mass = p_yes(item, url)
    if shape in ("masked", "placeholder"):
        return "FALSE POSITIVE", f"the value is a {shape}", shape, p
    hits = evidence.used_unflagged(value, root, sending, flagged, timeout=60)
    if hits:
        return "FALSE POSITIVE", f"a {shape} that tracked source uses with no rule flagging it: " + \
            ", ".join(f"{r}/{f}" for r, f in hits[:3]), shape, p
    if p is not None and mass >= 0.5 and p < secret_judge.BELOW:
        return "FALSE POSITIVE", f"the local model is sure it is a note (yes {p:.2f})", shape, p
    return "UNSURE", "treat it as a secret", shape, p


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--command", required=True, help="the denied shell command, verbatim")
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--model", default=os.environ.get("CODING_AGENT_GUARD_JUDGE_MODEL", DEFAULT_MODEL))
    ap.add_argument("--server", help="a llama-server already running on this machine, e.g. http://127.0.0.1:8080")
    ap.add_argument("--no-model", action="store_true", help="shape and code evidence only")
    args = ap.parse_args(argv)
    if args.server and not args.server.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        ap.error("--server must be on this machine: the values are candidate secrets")

    cfg = guard.load_config()
    rules = guard.build_rules(cfg, guard.known_secrets(cfg))
    warnings = []
    texts = [args.command] + guard.attached_files("Bash", {"command": args.command}, args.command, args.cwd) \
        + guard.git_texts(args.command, args.cwd, warnings)
    candidates, exact = {}, []
    for text in texts:
        found = []
        kinds = guard.scan(text, rules, found)
        for c in found:
            candidates.setdefault(c["value"], c)
        exact += [k for k in kinds if k not in leaks.GENERIC]
    for w in warnings:
        print(w)
    if not candidates and not exact:
        print("Nothing in what this command sends now is blocked by a rule (pushed or changed since?).")
        return 2

    sending = [repo for verb, repo, _ in guard.git_calls(args.command, args.cwd) if verb != "add"]
    root = os.environ.get("CLAUDE_PROJECT_DIR") or args.cwd
    url, server, note = args.server, None, None
    if not url and not args.no_model:
        server, note = start_server(args.model)
        url = server[1] if server else None
    try:
        rows = [verdict(c, rules, root, {evidence.toplevel(r) for r in sending}, url) + (c,)
                for c in candidates.values()]
    finally:
        if server:
            server[0].terminate()

    for kind in sorted(set(exact)):
        print(f"- SECRET: a {kind} match (exact format or stored value); never cleared")
    for n, (v, why, shape, p, c) in enumerate(rows, 1):
        where = locate(c["value"], sending) or "the command line"
        model = f"model yes {p:.2f}" if p is not None else "model not run"
        print(f"{n}. {where} | key '{c['key']}' | {len(c['value'])} chars | {shape} | {model} | {v}: {why}")
    if note:
        print(f"Model not run: {note}")
    real = len(exact) + sum(v != "FALSE POSITIVE" for v, *_ in rows)
    print(f"{len(rows) - sum(v != 'FALSE POSITIVE' for v, *_ in rows)} of {len(rows) + len(set(exact))} blocked values "
          f"are false positives." + (" Keep the rest out of the call, or ask the user." if real else ""))
    return 1 if real else 0


if __name__ == "__main__":
    sys.exit(main())
