"""Measure a local model as the secret judge (scripts/secret_judge.py) on what the GENERIC rules match.

  python bench/secrets/secret_judge_bench.py candidates --corpus FILE --out FILE
  python bench/secrets/secret_judge_bench.py run --cands FILE --model FILE.gguf --out FILE   (needs llama-cpp-python)
  python bench/secrets/secret_judge_bench.py report --cands FILE RUN...

candidates runs this tree's output rules over the corpus (corpus.py) and the hand-written lines (judge_cases.py) and
keeps each GENERIC match the judge would read, labelled a secret when its value overlaps a true secret of its case.
run asks the judge about each one, as the scoring server does, and keeps the share of yes and the time per match.
report prints, per model and threshold, the real secrets and the false positives it would clear.

Prints counts, rates and timings only, never a value or a text; the candidate file holds the corpus's fake values,
so it stays under .cache.
"""
import argparse
import json
import os
import resource
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import judge_cases  # noqa: E402
import leaks  # noqa: E402


def candidates(corpus_lines):
    """Each distinct GENERIC match in the corpus cases and the hand-written lines, with its source and label."""
    output = leaks.compile_patterns(leaks.OUTPUT_PATTERNS)
    rows, seen = [], set()

    def add(source, found, secret):
        for c in found:
            key = (c["key"], c["value"], c["context"])
            if key not in seen:
                seen.add(key)
                rows.append({"source": source, "secret": secret(c["value"]), **c})

    for line in corpus_lines:
        case, found = json.loads(line), []
        leaks.redact_output(case["text"], [], output, case.get("command", ""), candidates=found)
        truths = [t["value"] for t in case["truths"] if len(t["value"]) >= 4]
        add("corpus", found, lambda v: any(t in v or v in t for t in truths))
    for source, lines in (("hand", judge_cases.lines()), ("held", judge_cases.held_lines())):
        for text, secret in lines:
            found = []
            leaks.redact(text, [], candidates=found)
            add(source, found, lambda v, s=secret: s)
    return rows


def footprint_mb(pid):
    """The process's physical footprint, what the memory watchdog measures, from macOS footprint(1)."""
    try:
        out = subprocess.run(["footprint", "-p", str(pid)], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        if "phys_footprint:" in line:
            num, unit = line.split("phys_footprint:")[1].split()[:2]
            return float(num) * {"KB": 1 / 1024, "MB": 1, "GB": 1024}.get(unit, 1)
    return None


def run(args):
    from secret_judge import SecretJudge
    rows = [json.loads(line) for line in open(args.cands, encoding="utf-8")]
    started = time.perf_counter()
    judge = SecretJudge(args.model)
    load_s = time.perf_counter() - started
    judge.p_yes({"key": "password", "value": "warm-up", "context": "password: warm-up"})
    out = []
    for r in rows:
        started = time.perf_counter()
        p, mass = judge.p_yes(r)
        out.append({"p": p, "mass": mass, "ms": 1e3 * (time.perf_counter() - started)})
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"model": judge.name, "load_s": load_s, "footprint_mb": footprint_mb(os.getpid()),
                   "maxrss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e6, "rows": out}, f)


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def report(args):
    rows = [json.loads(line) for line in open(args.cands, encoding="utf-8")]
    for path in args.runs:
        res = json.load(open(path, encoding="utf-8"))
        scored = list(zip(rows, res["rows"]))
        ms = [s["ms"] for _, s in scored]
        print(f"\n{res['model']}: load {res['load_s']:.1f} s, peak resident {res['maxrss_mb']:.0f} MB, footprint "
              f"{res['footprint_mb'] or 0:.0f} MB, per match p50 {statistics.median(ms):.0f} ms, p95 {pct(ms, 0.95):.0f} ms")
        for below in args.below:
            counts = []
            for source in ("corpus", "hand", "held"):
                real = [s for r, s in scored if r["source"] == source and r["secret"]]
                benign = [s for r, s in scored if r["source"] == source and not r["secret"]]
                clear = lambda s: s["mass"] >= 0.5 and s["p"] < below
                counts.append(f"{source} real {sum(map(clear, real))}/{len(real)}, "
                              f"false positives {sum(map(clear, benign))}/{len(benign)}")
            print(f"  cleared below {below}: " + "; ".join(counts))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("candidates")
    c.add_argument("--corpus", required=True)
    c.add_argument("--out", required=True)
    r = sub.add_parser("run")
    r.add_argument("--cands", required=True)
    r.add_argument("--model", required=True)
    r.add_argument("--out", required=True)
    p = sub.add_parser("report")
    p.add_argument("--cands", required=True)
    p.add_argument("--below", type=float, nargs="+", default=[0.5, 0.25, 0.1, 0.05, 0.03, 0.01])
    p.add_argument("runs", nargs="+")
    args = ap.parse_args()
    if args.cmd == "candidates":
        with open(args.corpus, encoding="utf-8") as f:
            rows = candidates(f)
        with open(args.out, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)
        counts = {}
        for r in rows:
            name = f"{r['source']}/{'secret' if r['secret'] else 'benign'}"
            counts[name] = counts.get(name, 0) + 1
        print(json.dumps(counts, sort_keys=True))
    else:
        {"run": run, "report": report}[args.cmd](args)


if __name__ == "__main__":
    main()
