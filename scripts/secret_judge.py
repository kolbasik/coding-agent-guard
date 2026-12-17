"""Secret judge: a small local model that clears a secret-shaped match when the value is prose about a secret.

It reads only what a GENERIC rule matched (leaks.judge_item: the key's name, the value and a short window of its line)
and runs inside the scoring server from a GGUF file on this machine, through llama-cpp-python: the candidate never
leaves the machine. It is asked "could the value be the secret itself?" and clears the value only when yes takes less
than `below` of the yes/no answer; unsure, a long value or more items than it has time for stay kept.

Needs llama-cpp-python; guard.py does not.
"""
import os
import re
import threading

PROMPT = (
    "You review one finding of a secret scanner. It saw a key whose name mentions a secret (password, token, "
    "secret, credentials, API key) followed by a value, and it will block or hide the value unless you clear it. "
    "Answer no only when the value is plainly a note about the secret written for people: where it is kept, who "
    "owns or has it, whether it changed, expired or is pending, how to get it, or what kind of account it is. "
    "Answer yes when the value could be the secret itself: any password, passphrase, token, key or login, "
    "including a passphrase of ordinary words that say nothing about an account (such words are picked to be "
    "memorable, not to describe anything), and a user name with a password. When in doubt, answer yes. "
    "Answer with one word: yes or no.")
MAX_VALUE = 200   # characters; a longer value is a blob or a key, never a note
MAX_ITEMS = 12    # per request, about 2 s on the measured model; the rest stay kept
BELOW = 0.25      # clear only when yes takes less than this; measured on Qwen3.5-4B Q4_K_M


def local_model(path):
    """path, when it is a GGUF file on this machine; a URL, an Ollama name (gemma4:cloud) or anything else is refused,
    so the judge cannot send a candidate secret anywhere."""
    if re.match(r"[a-z][a-z0-9+.-]*://", path, re.I) or ":cloud" in path or not path.endswith(".gguf") \
            or not os.path.isfile(path):
        raise ValueError(f"the secret judge runs only a local .gguf file, not {path!r}")
    return path


class SecretJudge:
    def __init__(self, path, below=BELOW):
        self.name = os.path.basename(local_model(path))
        from llama_cpp import Llama   # only a server with a secret judge needs it
        from llama_cpp.llama_chat_format import Jinja2ChatFormatter
        self.below = below
        self.llm = Llama(path, n_ctx=1024, n_gpu_layers=-1, verbose=False)
        special = lambda token: self.llm.detokenize([token], special=True).decode() if token >= 0 else ""
        self.template = Jinja2ChatFormatter(self.llm.metadata["tokenizer.chat_template"],
                                            special(self.llm.token_eos()), special(self.llm.token_bos()))
        first = lambda word: self.llm.tokenize(word.encode(), add_bos=False)[0]
        self.yes, self.no = [first("yes"), first("Yes")], [first("no"), first("No")]
        self.lock = threading.Lock()

    def p_yes(self, item):
        """The share of yes in the model's yes/no answer, and how much of its next token those two answers take."""
        question = (f"Key: {item['key'] or '(none)'}\nValue: {item['value']}\nText around it: {item['context']}\n\n"
                    "Could the value be the secret itself?")
        prompt = self.template(messages=[{"role": "system", "content": PROMPT}, {"role": "user", "content": question}],
                               enable_thinking=False).prompt   # a thinking model answers at once
        import numpy as np   # comes with llama-cpp-python
        tokens = self.llm.tokenize(prompt.encode(), add_bos=False, special=True)
        if len(tokens) >= self.llm.n_ctx():
            return 1.0, 1.0
        with self.lock:
            self.llm.reset()   # a hybrid model (Qwen3.5) cannot drop part of its state, so nothing is reused
            self.llm.eval(tokens)
            logits = np.ctypeslib.as_array(self.llm._ctx.get_logits(), shape=(self.llm.n_vocab(),)).copy()
        p = np.exp(logits - logits.max())
        p /= p.sum()
        yes, no = float(p[self.yes].sum()), float(p[self.no].sum())
        return (yes / (yes + no) if yes + no else 1.0), yes + no

    def clear(self, items):
        """True for each item the model is sure is no secret; an unsure answer, a long value or an item past
        MAX_ITEMS is False."""
        out = []
        for i, item in enumerate(items):
            if i >= MAX_ITEMS or len(item["value"]) > MAX_VALUE:
                out.append(False)
                continue
            p, mass = self.p_yes(item)
            out.append(mass >= 0.5 and p < self.below)
        return out
