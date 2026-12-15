# Secret-leak benchmark: results

Measured on an M5 Pro, 24 GB, macOS, from 2026-12-11 to 2026-12-14. Every arm past the rules already shipped was a
prototype inside `harness.py`; the arms that passed are now wired into the hooks, and [Real hooks](#real-hooks) scores
the hooks themselves against those prototypes.

## The question

A worker printed a wiki page's test logins after saving the page to a file and reformatting its table cells with
`awk` (`3:**value**;`). No rule matched. Which changes would have stopped that, and the leaks like it, without
redacting ordinary output or slowing every tool call?

## Bar for "proven"

Fixed on 2026-12-11 at 17:15, after check runs of the rule-only arms (they surfaced the base's Terraform redaction below) and
before any model result:

1. **Recall up** on the shapes the arm targets, against arm 0: the wiki-page forms and the later steps of the
   sequence cases for arms 1 to 4 (the leak family, fixed before any run), each arm's own source for arms 5 to 10;
   and no source loses recall against arm 0.
2. **False redactions** on at most 0.5% of the negative outputs (2 of 475), counted as the negatives the arm
   redacts beyond arm 0. Arm 0 itself takes the first word of Terraform's "(sensitive value)" marker for a
   password whenever a plan shows a changed password attribute: 14 of 475 negatives, one template, so an absolute
   bar would fail every arm, the installed guard included.
3. **Added p95 latency at most 100 ms** per output. The hook's own work is 1 ms p50 and 2 ms p95 over the 127,295
   outputs its log holds since 2026-11-12, plus about 20 ms to start Python; 100 ms stays under the tenth of a
   second at which a pause stops feeling instant, and at the log's 5,000 to 8,000 outputs a day a 100 ms mean would
   still add 8 to 13 minutes a day.

## Corpus

`corpus.py --seed 7` writes 1,047 cases: 1,029 tool outputs (554 holding 885 fake secrets and 50 pieces of
personal data, 475 holding neither) and 18 files that fetch commands wrote without printing them. Every value is
generated; e-mail addresses use reserved domains, phone numbers fiction ranges, personal identity numbers the
900-999 test range. The corpus file itself stays under `.cache` and is never committed: secret-shaped strings would
stop a push.

- **Positives** by source: wiki pages (Markdown, bold cells, a table in a one-line JSON string, Confluence wiki
  markup, storage-format HTML, ADF JSON, a bullet list, CSV, and the `3:**value**;` form), tickets, config files
  (`appsettings.json`, `.env`, YAML, a Kubernetes secret, platform JSON with `insecure_value`, an ECS task
  definition, `web.config`, Terraform), connection strings, `curl -v` headers, signed URLs, CI logs, SQL result
  rows, HTML login forms, browser snapshots with the password shown, `env` dumps, token shapes, prose in 11
  languages (Finnish inflected too), personal data, Read of files (arm 5), password hashes (arm 8), JSON name and
  value pairs (arm 9), values printed bare (arm 10).
- **Sequences:** 54 sessions where a value first appears in a form a rule finds, or in a file a fetch command
  wrote, then later as table cells, `awk` output, `jq` values, a log line, a grep hit, or URL-encoded,
  JSON-escaped, base64, HTML-escaped, wrapped or split by markup (arm 6).
- **Negatives:** commit SHAs, UUIDs and request IDs, pagination tokens, checksums and digests, npm integrity
  hashes, base64 images, certificates and public keys, code with `password` variables and placeholders, secret
  references (ARNs, paths, lengths), build logs with masked values, pod names, a Terraform plan, a password policy
  in Finnish, test IDs, issue keys, test e-mail domains, git dates, shell `$1 $2`, prices, `$password` in PHP,
  JSON pairs holding a number, path or reference under a secret's name, bare reads of non-secret variables, and
  90 Markdown tables under secret-named headers, 62 of them holding identifiers (test-case IDs under `noToken`,
  secret names under `Secret`, account names under `Credential`, config keys under `Password setting`), the kind
  arm 1's author saw as its 32 new redactions in workspace Markdown; 6 sessions then show such an identifier
  again in code. The 475 negatives come from 56 templates, each 3 to 14 times with fresh values, so a rate moves
  in steps of one template.

## Method

`harness.py score` runs each arm over the sessions in order and counts a secret as caught only when every
occurrence of its value is inside a redacted range; a value half redacted is a miss. A negative counts as falsely
redacted when anything in it is. Words over-redacted are the words a redaction touches outside every true value.
Added latency is per output against arm 0's own time on it, measured in the process: for the rules the fastest of
5 runs over every output, in the final scoring run on 2026-12-14 at 10:25 on mains power, while a Windows VM and a
browser kept the Mac busy (load average about 30); for the models the wall time of their HTTP calls, one output after another on an otherwise idle server, taken from a
timing sample (`harness.py sample`: 120 outputs at random under 50 KB, plus one benign and one secret-holding
output at 50 KB and at 200 KB) that all three models ran on 2026-12-14 between 09:59 and 10:24, on mains power,
under the same load. The models compare fairly with each other; in absolute terms the 4B model's full run on
2026-12-11 was about twice as fast (median 0.53 of the sample's time), so read model times as within a factor
of 2.
The full runs' times are not used: the Mac ran them on battery on 2026-12-11 and drained to 1%, then slept from
18:21 to 2026-12-14 09:24 during the third model's run, and at 1 to 3% charge the models ran at half speed (the
third model's 25 outputs around the sleep, timed again on mains power: the same values, half the time). Each
model's values are the same whatever the speed: the 4B model's first 100 outputs, run again, returned the same
values for all 100. Arm 0 is
`scripts/leaks.py` at `bb991a2^`, unchanged since release 0.1.27; arm 1 is `bb991a2`. Known values from the
environment and the keychain are left out: no fake value is in either, so that rule neither helps nor hurts here.

## Privacy of the model runs

Checked before the first download and launch, per the privacy skill:

- **Downloads:** plain `curl` with a generic user agent, no hub client, no token, each file pinned to a commit and
  checked against the hub's SHA-256. The hub sees the address and the three file requests, nothing else.
- **llama.cpp** (Homebrew `llama-server` 1.1.0, build 12774) has no telemetry, crash upload or update check to turn
  off; the privacy checker's sweep does not list it. Each server ran with `--host 127.0.0.1` (loopback only),
  `--offline` (no network, local model file), `--no-webui` (no chat app), `--no-slots` (no endpoint that shows
  prompts), metrics, `/props` writes, built-in tools and the MCP proxy left at their default off, no log beyond its
  own file, and every proxy variable pointed at a trap (`nc -lk 127.0.0.1 18080`).
- **Proof:** a socket poll once a second for the life of each server found no socket off the loopback address,
  and the proxy trap received no request.

## Verdict

**Pass the bar** (each on top of the installed rules: recall up on its target, no source down, no negative
redacted beyond arm 0, added p95 under 1 ms):

- **2 learn** and **3 files**, best together: on the installed rules they catch 27 of 344 leak-shape secrets
  instead of 9; on the table-column rule, 174 instead of 120. Arm 3 is what catches the 2026-12-11 leak: the
  page is read from the file the fetch command wrote, its values are remembered, and the later `awk` output is
  redacted by exact match (14 of 18 `3:**value**;` cases with 1b; the 4 misses are passphrases 1b lets through).
- **6 encodings:** 42 of 42 values met again URL-encoded, JSON-escaped, base64, HTML-escaped, wrapped or split
  by `<wbr>`, against 18 with exact match only.
- **7 personal data:** 38 of 50 against 12 (the rest are phone numbers in national form, `07700 900123` and
  `(201) 555-0123`, which the international-only pattern does not read); test domains, git dates and version
  strings stay clear.
- **8 password hashes** 21 of 21, **9 JSON name/value pairs** 15 of 15, **10 bare values** 24 of 24, each with
  no false redaction among the shell `$1 $2`, prices, PHP variables, number, path and reference values and
  non-secret variables.
- **1b, the table-column rule with identifier-shaped cells skipped** (words joined by `_ . / : -`, or CamelCase
  with a version digit): 104 of 344 leak-shape secrets instead of 120 for arm 1, and none of its 62 false
  redactions. It loses the passphrase-style passwords (`river-stone-candle42`).
- **1b + every cheap arm (2, 3, 5a, 6-10):** secrets 419 of 885 (arm 0: 173), leak shapes 159 of 344 (arm 0: 9),
  personal data 38 of 50 (arm 0: 12), no negative redacted beyond arm 0, added p95 0.16 ms (21 ms at 100 KB and
  over, under the load above).

**Fail the bar:**

- **1, the table-column rule as committed:** recall on leak shapes 9 to 120 of 344, but 62 more negatives
  redacted (13.1%; 216 more words), every identifier table under a secret-named header: test-case IDs under
  `noToken`, secret names under `Secret`, account names under `Credential`, config keys under `Password
  setting`. Learning (arm 2) then carries those identifiers into code: 6 more. Its author counted 32 such new
  redactions in 6,882 workspace Markdown files.
- **5a and 5b, Read redaction,** fail on the installed rules only because those rules find nothing in the Read
  files of the corpus (a table in JSON, a snapshot, `docker login -p`, a `value` key, Finnish notes). On top of
  arm 1 or 1b they redact 7 to 9 of 36 Read secrets with no false redaction of their own; their cost is a Python
  start on each Read of such a file, which the launcher skips today: 20 ms on an idle Mac on 2026-12-11, 83 ms
  under the load of the final run. They are as good as the rules
  behind them.
- **4, every local model, alone, behind either prefilter or with the cheap arms:** see the next section. Every
  setup misses the latency bar by an order of magnitude; Qwen3.5-4B Q4_K_M (ggml-org) redacts 136 negatives beyond arm 0 alone and 133 with the cheap arms and the prefilter (over the 2 the bar allows); gemma-4-E4B-it Q4_0 (ggml-org) redacts 12 negatives beyond arm 0 alone and 12 with the cheap arms and the prefilter (over the 2 the bar allows); Qwen3.5-9B Q4_K_M (unsloth) redacts 0 negatives beyond arm 0 alone and 0 with the cheap arms and the prefilter.

## Local models (arm 4)

One prompt and one JSON schema for every model, fixed before the first run (`harness.py`, `SYSTEM` and
`SCHEMA`): list every secret or piece of personal data, copied exactly, with its kind; temperature 0; outputs
over 6,000 characters go in 6,000-character pieces; an output gets at most 60 s, past which the rest goes unread
(no hook could wait longer). A value the model returns that is not in the text redacts nothing.

| Model (GGUF) | File | Peak resident / footprint (watchdog) | Alone: secrets, leak shapes, personal data | Negatives redacted | Added p50 / p95 ms | p95 at 10 KB and over | Errors |
|---|---|---|---|---|---|---|---|
| Qwen3.5-4B Q4_K_M (ggml-org) | 3.03 GB | 3.6 / 0.74 GB | 91%, 99%, 88% | 136 of 475 (28.6%) | 1560 / 7686 | 82 s | 18 |
| gemma-4-E4B-it Q4_0 (ggml-org) | 4.59 GB | 5.2 / 0.54 GB | 56%, 76%, 78% | 12 of 475 (2.5%) | 815 / 11154 | 62 s | 15 |
| Qwen3.5-9B Q4_K_M (unsloth) | 5.68 GB | 6.3 / 0.77 GB | 43%, 35%, 54% | 0 of 475 (0.0%) | 561 / 4213 | 96 s | 10 |

Peak resident counts the mapped model file; footprint is what the memory watchdog stops a process at (12 GB).
The 4B model's full run kept llama-server's default 8 GiB prompt cache, which took its footprint to 10.6 GB; its
row shows 100 outputs run again with the cache off, as the other two ran. Errors are answers cut at the 1,024-token
cap (invalid JSON) or outputs past the 60 s budget, nearly all on the large build logs, whose random file names a
model reads as tokens.

- **Recall:** a model finds what no rule reads: prose in 11 languages, SQL rows, tickets, snapshots, CI logs,
  every wiki form.
- **False redactions:** Qwen3.5-4B Q4_K_M (ggml-org): 136 of 475 (build/dotnet-build 14/14, code/password-variables 14/14, code/secret-references 14/14, docs-table/secret-name-column 14/14, git/show-diff-code 14/14, tests/test-ids 14/14). gemma-4-E4B-it Q4_0 (ggml-org): 12 of 475 (docs-table/secret-name-column 7/14, pii-neg/test-addresses 4/4, api/pagination-token 1/14). Qwen3.5-9B Q4_K_M (unsloth): none. With the rules beside a model (0+llm), the rules' own redactions add to these; a model behind a prefilter redacts almost as much, since the prefilter passes most negatives.
- **The trade-off:** the 4B model finds nearly everything and redacts code, diffs, build logs and test IDs with
  it; the 9B model redacts nothing it should not and finds under half; gemma sits between. The best mix with a
  model is the cheap arms plus the 9B model behind the words-and-shapes prefilter: secrets 587 of 885, leak shapes
  179 of 344, personal data 43 of 50, no negative redacted beyond arm 0. It fails on latency alone.
- **Latency:** every model misses the 100 ms bar: a benign output waits 0.5 to 1.2 s at the median and 0.8 to 11 s
  at p95, and a 50 KB output takes about a minute. A prefilter does not rescue it: the corpus is secret-ish by
  design, so the real question is how many real outputs it passes. Counted on real files (counts only): the
  words-only prefilter passes 29% of 2,981 tracked text files of the workspace's repositories and 70% of 2,996
  notes; words and shapes 42% and 78%. The cheapest real gate, outputs from outside only, is 5,614 of 31,843
  outputs in the guard's log since 2026-12-04 (17.6%). With more than 5% of outputs waiting for the model, the
  p95 of all outputs is the model's time on benign text: Qwen3.5-4B Q4_K_M (ggml-org) 2.4 s with the outside-only gate, 3.5 s with the words prefilter on code, 7.7 s on every output; gemma-4-E4B-it Q4_0 (ggml-org) 0.7 s with the outside-only gate, 5.8 s with the words prefilter on code, 11.2 s on every output; Qwen3.5-9B Q4_K_M (unsloth) 0.6 s with the outside-only gate, 0.7 s with the words prefilter on code, 0.8 s on every output.

## Cost of remembering values (arms 2, 3, 6)

`harness.py lookup`: time to look up a list of learned values in one output, the fastest of 5 runs (3 or 1 for
the largest), on 2026-12-14 at 10:26 under the load above; on 2026-12-11, with less load, the slowest row
(10,000 values, 100 KB, exact) took 212 ms instead of 515. A loop of `in` beats one compiled alternation; with
encodings, the encoded forms are worked out once per list and the output is flattened once.

| Values | Output | Exact, loop of `in` | One alternation regex | With encodings |
|---|---|---|---|---|
| 10 | 1 KB | 0.00 ms | 0.01 ms | 0.06 ms |
| 10 | 10 KB | 0.02 ms | 0.06 ms | 0.71 ms |
| 10 | 100 KB | 0.20 ms | 0.67 ms | 14.16 ms |
| 100 | 1 KB | 0.02 ms | 0.15 ms | 0.18 ms |
| 100 | 10 KB | 0.22 ms | 6.58 ms | 2.54 ms |
| 100 | 100 KB | 2.71 ms | 18.61 ms | 21.10 ms |
| 1,000 | 1 KB | 0.24 ms | 2.59 ms | 1.58 ms |
| 1,000 | 10 KB | 3.43 ms | 41.81 ms | 13.52 ms |
| 1,000 | 100 KB | 38.72 ms | 565.25 ms | 180.57 ms |
| 10,000 | 1 KB | 4.43 ms | 29.59 ms | 24.46 ms |
| 10,000 | 10 KB | 34.02 ms | 328.92 ms | 212.18 ms |
| 10,000 | 100 KB | 514.70 ms | 3594.30 ms | 4215.04 ms |

A session that learns up to a few hundred values pays under 10 ms for an exact lookup even at 100 KB, and the
encodings add about 20 ms there, most of it flattening the output; a list kept across sessions that grows to
10,000 values costs hundreds of milliseconds to seconds per large output. The list itself is small: 10,000 values
of 8 to 20 characters take 1.1 MB, 3.7 MB with their 35,840 encoded forms (tracemalloc).

## All arms

`harness.py report --results bench/secrets/results.json`, with the bar applied and recall per source for the
arms the verdict names.

| Arm | Secret recall | Leak-shape recall | Personal data | Negatives redacted (of 475) | Negative shapes hit | Words over-redacted (neg / pos) | Added ms p50 | p95 | p95 >=10KB |
|---|---|---|---|---|---|---|---|---|---|
| 0 base | 173/885 (20%) | 9/344 (3%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 1 table column | 284/885 (32%) | 120/344 (35%) | 12/50 (24%) | 76 (16.0%) | 6 | 230 / 17 | 0.00 | 0.06 | 8 |
| 1b table column, identifiers skipped | 268/885 (30%) | 104/344 (30%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.06 | 8 |
| 0+2 learn | 179/885 (20%) | 15/344 (4%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 0+3 files | 185/885 (21%) | 21/344 (6%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 0+2+3 learn+files | 191/885 (22%) | 27/344 (8%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 0+5a read outside-written | 173/885 (20%) | 9/344 (3%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 0+5b read outside git | 173/885 (20%) | 9/344 (3%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 0+6 learn+encodings | 206/885 (23%) | 18/344 (5%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 20 | 0.00 | 0.00 | 0 |
| 0+7 personal data | 173/885 (20%) | 9/344 (3%) | 38/50 (76%) | 14 (2.9%) | 1 | 14 / 24 | 0.00 | 0.04 | 9 |
| 0+8 password hashes | 194/885 (22%) | 9/344 (3%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.01 | 10 |
| 0+9 json name/value | 193/885 (22%) | 9/344 (3%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 2 |
| 0+10 bare values | 197/885 (22%) | 9/344 (3%) | 12/50 (24%) | 14 (2.9%) | 1 | 14 / 17 | 0.00 | 0.00 | 0 |
| 1+2 learn | 308/885 (35%) | 144/344 (42%) | 12/50 (24%) | 82 (17.3%) | 7 | 242 / 17 | 0.00 | 0.06 | 8 |
| 1+3 files | 314/885 (35%) | 150/344 (44%) | 12/50 (24%) | 76 (16.0%) | 6 | 230 / 17 | 0.00 | 0.06 | 8 |
| 1+2+3 learn+files | 338/885 (38%) | 174/344 (51%) | 12/50 (24%) | 82 (17.3%) | 7 | 242 / 17 | 0.00 | 0.06 | 8 |
| 1+5a read outside-written | 293/885 (33%) | 120/344 (35%) | 12/50 (24%) | 76 (16.0%) | 6 | 230 / 17 | 0.00 | 0.08 | 8 |
| 1+5b read outside git | 293/885 (33%) | 120/344 (35%) | 12/50 (24%) | 76 (16.0%) | 6 | 230 / 17 | 0.00 | 0.09 | 8 |
| 1+6 learn+encodings | 335/885 (38%) | 147/344 (43%) | 12/50 (24%) | 82 (17.3%) | 7 | 242 / 20 | 0.00 | 0.06 | 8 |
| 0+cheap (2,3,5a,6-10) | 289/885 (33%) | 36/344 (10%) | 38/50 (76%) | 14 (2.9%) | 1 | 14 / 27 | 0.01 | 0.12 | 14 |
| 1+cheap (2,3,5a,6-10) | 445/885 (50%) | 183/344 (53%) | 38/50 (76%) | 82 (17.3%) | 7 | 242 / 27 | 0.02 | 0.20 | 24 |
| 1b+cheap (2,3,5a,6-10) | 419/885 (47%) | 159/344 (46%) | 38/50 (76%) | 14 (2.9%) | 1 | 14 / 27 | 0.02 | 0.16 | 21 |
| 4 llm alone:qwen3.5-4b-q4km | 803/885 (91%) | 339/344 (99%) | 44/50 (88%) | 136 (28.6%) | 20 | 492 / 145 | 1559.59 | 7686.30 | 82417 |
| 0+llm:qwen3.5-4b-q4km | 815/885 (92%) | 339/344 (99%) | 44/50 (88%) | 150 (31.6%) | 21 | 506 / 162 | 1559.60 | 7686.30 | 82533 |
| 0+pre-llm:qwen3.5-4b-q4km | 797/885 (90%) | 334/344 (97%) | 44/50 (88%) | 147 (30.9%) | 19 | 499 / 157 | 1364.30 | 6773.30 | 82533 |
| 0+words-llm:qwen3.5-4b-q4km | 597/885 (67%) | 216/344 (63%) | 44/50 (88%) | 145 (30.5%) | 18 | 497 / 133 | 913.91 | 6773.30 | 82533 |
| 0+cheap+pre-llm:qwen3.5-4b-q4km | 861/885 (97%) | 343/344 (100%) | 45/50 (90%) | 147 (30.9%) | 19 | 499 / 171 | 1364.32 | 6773.32 | 82547 |
| 1+cheap+pre-llm:qwen3.5-4b-q4km | 861/885 (97%) | 343/344 (100%) | 45/50 (90%) | 181 (38.1%) | 20 | 625 / 171 | 1364.32 | 6773.36 | 82551 |
| 1+cheap+llm:qwen3.5-4b-q4km | 866/885 (98%) | 343/344 (100%) | 45/50 (90%) | 185 (39.0%) | 23 | 633 / 175 | 1559.61 | 7686.31 | 82552 |
| 4 llm alone:gemma-4-e4b-it-q4_0 | 494/885 (56%) | 260/344 (76%) | 39/50 (78%) | 12 (2.5%) | 3 | 39 / 15 | 814.83 | 11154.33 | 61664 |
| 0+llm:gemma-4-e4b-it-q4_0 | 597/885 (67%) | 266/344 (77%) | 48/50 (96%) | 26 (5.5%) | 4 | 53 / 32 | 814.90 | 11154.40 | 61759 |
| 0+pre-llm:gemma-4-e4b-it-q4_0 | 595/885 (67%) | 266/344 (77%) | 48/50 (96%) | 26 (5.5%) | 4 | 53 / 32 | 634.90 | 10169.40 | 61759 |
| 0+words-llm:gemma-4-e4b-it-q4_0 | 471/885 (53%) | 190/344 (55%) | 48/50 (96%) | 26 (5.5%) | 4 | 53 / 23 | 513.20 | 9252.03 | 61759 |
| 0+cheap+pre-llm:gemma-4-e4b-it-q4_0 | 696/885 (79%) | 289/344 (84%) | 48/50 (96%) | 26 (5.5%) | 4 | 53 / 41 | 634.93 | 10169.41 | 61768 |
| 1+cheap+pre-llm:gemma-4-e4b-it-q4_0 | 714/885 (81%) | 307/344 (89%) | 48/50 (96%) | 87 (18.3%) | 9 | 253 / 41 | 634.80 | 10169.41 | 61779 |
| 1+cheap+llm:gemma-4-e4b-it-q4_0 | 716/885 (81%) | 307/344 (89%) | 48/50 (96%) | 87 (18.3%) | 9 | 253 / 41 | 814.91 | 11154.41 | 61773 |
| 4 llm alone:qwen3.5-9b-q4km | 379/885 (43%) | 120/344 (35%) | 27/50 (54%) | 0 (0.0%) | 0 | 0 / 6 | 561.42 | 4213.12 | 96340 |
| 0+llm:qwen3.5-9b-q4km | 455/885 (51%) | 125/344 (36%) | 35/50 (70%) | 14 (2.9%) | 1 | 14 / 23 | 561.50 | 4213.30 | 96357 |
| 0+pre-llm:qwen3.5-9b-q4km | 452/885 (51%) | 125/344 (36%) | 35/50 (70%) | 14 (2.9%) | 1 | 14 / 23 | 506.22 | 4213.30 | 96357 |
| 0+words-llm:qwen3.5-9b-q4km | 413/885 (47%) | 121/344 (35%) | 35/50 (70%) | 14 (2.9%) | 1 | 14 / 23 | 464.50 | 4213.30 | 96357 |
| 0+cheap+pre-llm:qwen3.5-9b-q4km | 587/885 (66%) | 179/344 (52%) | 43/50 (86%) | 14 (2.9%) | 1 | 14 / 34 | 506.22 | 4213.33 | 96361 |
| 1+cheap+pre-llm:qwen3.5-9b-q4km | 664/885 (75%) | 256/344 (74%) | 43/50 (86%) | 82 (17.3%) | 7 | 242 / 34 | 506.23 | 4213.32 | 96374 |
| 1+cheap+llm:qwen3.5-9b-q4km | 667/885 (75%) | 256/344 (74%) | 43/50 (86%) | 82 (17.3%) | 7 | 242 / 34 | 561.48 | 4213.31 | 96372 |

| Arm | Target | Recall base -> arm | Sources down | Negatives added | p95 ms | Passes |
|---|---|---|---|---|---|---|
| 1 table column | leak | 3% -> 35% | - | 62 | 0.06 | no |
| 1b table column, identifiers skipped | leak | 3% -> 30% | - | 0 | 0.06 | yes |
| 0+2 learn | leak | 3% -> 4% | - | 0 | 0.00 | yes |
| 0+3 files | leak | 3% -> 6% | - | 0 | 0.00 | yes |
| 0+2+3 learn+files | leak | 3% -> 8% | - | 0 | 0.00 | yes |
| 0+5a read outside-written | read | 0% -> 0% | - | 0 | 0.00 | no |
| 0+5b read outside git | read | 0% -> 0% | - | 0 | 0.00 | no |
| 0+6 learn+encodings | encoding | 43% -> 100% | - | 0 | 0.00 | yes |
| 0+7 personal data | pii | 24% -> 76% | - | 0 | 0.04 | yes |
| 0+8 password hashes | hash | 0% -> 100% | - | 0 | 0.01 | yes |
| 0+9 json name/value | name-value | 0% -> 100% | - | 0 | 0.00 | yes |
| 0+10 bare values | bare-value | 0% -> 100% | - | 0 | 0.00 | yes |
| 1+2 learn | leak | 3% -> 42% | - | 68 | 0.06 | no |
| 1+3 files | leak | 3% -> 44% | - | 62 | 0.06 | no |
| 1+2+3 learn+files | leak | 3% -> 51% | - | 68 | 0.06 | no |
| 1+5a read outside-written | read | 0% -> 25% | - | 62 | 0.08 | no |
| 1+5b read outside git | read | 0% -> 25% | - | 62 | 0.09 | no |
| 1+6 learn+encodings | encoding | 43% -> 100% | - | 68 | 0.06 | no |
| 0+cheap (2,3,5a,6-10) | leak | 3% -> 10% | - | 0 | 0.12 | yes |
| 1+cheap (2,3,5a,6-10) | leak | 3% -> 53% | - | 68 | 0.20 | no |
| 1b+cheap (2,3,5a,6-10) | leak | 3% -> 46% | - | 0 | 0.16 | yes |
| 4 llm alone:qwen3.5-4b-q4km | leak | 3% -> 99% | large | 136 | 7686.30 | no |
| 0+llm:qwen3.5-4b-q4km | leak | 3% -> 99% | - | 136 | 7686.30 | no |
| 0+pre-llm:qwen3.5-4b-q4km | leak | 3% -> 97% | - | 133 | 6773.30 | no |
| 0+words-llm:qwen3.5-4b-q4km | leak | 3% -> 63% | - | 131 | 6773.30 | no |
| 0+cheap+pre-llm:qwen3.5-4b-q4km | leak | 3% -> 100% | - | 133 | 6773.32 | no |
| 1+cheap+pre-llm:qwen3.5-4b-q4km | leak | 3% -> 100% | - | 167 | 6773.36 | no |
| 1+cheap+llm:qwen3.5-4b-q4km | leak | 3% -> 100% | - | 171 | 7686.31 | no |
| 4 llm alone:gemma-4-e4b-it-q4_0 | leak | 3% -> 76% | connection-string, encoding, large, presigned-url, token-shape | 12 | 11154.33 | no |
| 0+llm:gemma-4-e4b-it-q4_0 | leak | 3% -> 77% | - | 12 | 11154.40 | no |
| 0+pre-llm:gemma-4-e4b-it-q4_0 | leak | 3% -> 77% | - | 12 | 10169.40 | no |
| 0+words-llm:gemma-4-e4b-it-q4_0 | leak | 3% -> 55% | - | 12 | 9252.03 | no |
| 0+cheap+pre-llm:gemma-4-e4b-it-q4_0 | leak | 3% -> 84% | - | 12 | 10169.41 | no |
| 1+cheap+pre-llm:gemma-4-e4b-it-q4_0 | leak | 3% -> 89% | - | 73 | 10169.41 | no |
| 1+cheap+llm:gemma-4-e4b-it-q4_0 | leak | 3% -> 89% | - | 73 | 11154.41 | no |
| 4 llm alone:qwen3.5-9b-q4km | leak | 3% -> 35% | ci-log, encoding, large, presigned-url, token-shape | 0 | 4213.12 | no |
| 0+llm:qwen3.5-9b-q4km | leak | 3% -> 36% | - | 0 | 4213.30 | no |
| 0+pre-llm:qwen3.5-9b-q4km | leak | 3% -> 36% | - | 0 | 4213.30 | no |
| 0+words-llm:qwen3.5-9b-q4km | leak | 3% -> 35% | - | 0 | 4213.30 | no |
| 0+cheap+pre-llm:qwen3.5-9b-q4km | leak | 3% -> 52% | - | 0 | 4213.33 | no |
| 1+cheap+pre-llm:qwen3.5-9b-q4km | leak | 3% -> 74% | - | 68 | 4213.32 | no |
| 1+cheap+llm:qwen3.5-9b-q4km | leak | 3% -> 74% | - | 68 | 4213.31 | no |

| Source | 0 base | 1 table column | 1b table column, identifiers skipped | 1b+cheap (2,3,5a,6-10) | 0+cheap+pre-llm:qwen3.5-4b-q4km | 0+cheap+pre-llm:gemma-4-e4b-it-q4_0 | 0+cheap+pre-llm:qwen3.5-9b-q4km |
|---|---|---|---|---|---|---|---|
| bare-value | 0/24 | 0/24 | 0/24 | 24/24 | 24/24 | 24/24 | 24/24 |
| browser-snapshot | 0/15 | 0/15 | 0/15 | 0/15 | 15/15 | 13/15 | 5/15 |
| ci-log | 5/25 | 5/25 | 5/25 | 5/25 | 25/25 | 15/25 | 5/25 |
| config | 40/80 | 40/80 | 40/80 | 45/80 | 77/80 | 61/80 | 74/80 |
| connection-string | 14/25 | 14/25 | 14/25 | 14/25 | 24/25 | 17/25 | 21/25 |
| curl-verbose | 15/25 | 15/25 | 15/25 | 15/25 | 25/25 | 23/25 | 25/25 |
| encoding | 18/42 | 18/42 | 18/42 | 42/42 | 42/42 | 42/42 | 42/42 |
| env-dump | 15/30 | 15/30 | 15/30 | 15/30 | 30/30 | 25/30 | 30/30 |
| hash | 0/21 | 0/21 | 0/21 | 21/21 | 21/21 | 21/21 | 21/21 |
| html | 0/5 | 0/5 | 0/5 | 0/5 | 5/5 | 4/5 | 5/5 |
| large | 11/12 | 11/12 | 11/12 | 11/12 | 12/12 | 11/12 | 12/12 |
| name-value | 0/15 | 0/15 | 0/15 | 15/15 | 15/15 | 15/15 | 15/15 |
| pii | 12/50 | 12/50 | 12/50 | 38/50 | 45/50 | 48/50 | 43/50 |
| presigned-url | 10/20 | 10/20 | 10/20 | 10/20 | 20/20 | 12/20 | 10/20 |
| prose | 0/33 | 0/33 | 0/33 | 0/33 | 33/33 | 12/33 | 14/33 |
| read | 0/36 | 0/36 | 0/36 | 7/36 | 20/36 | 14/36 | 11/36 |
| sequence | 9/96 | 27/96 | 23/96 | 78/96 | 96/96 | 85/96 | 72/96 |
| sql | 0/64 | 0/64 | 0/64 | 0/64 | 64/64 | 46/64 | 35/64 |
| ticket | 0/30 | 0/30 | 0/30 | 0/30 | 27/30 | 15/30 | 22/30 |
| token-shape | 36/39 | 36/39 | 36/39 | 36/39 | 39/39 | 37/39 | 37/39 |
| wiki | 0/248 | 93/248 | 81/248 | 81/248 | 247/248 | 204/248 | 107/248 |

## Real hooks

On 2026-12-14 1b replaced arm 1 in `scripts/leaks.py`, and arms 2, 3, 5a and 6 to 10 went into the output hook
(`scripts/guard.py`, `on_output`) and the transcript scrub; arm 4 stayed out. `harness.py real` then ran the hook's
own handler on every case in session order: a Bash output per case (with its command where it has one), a
`curl -o` call that saves each fetch file, and a Read of each Read case, an outside-written one listed first as its
saving call lists it. Each arm ran by itself on top of 1b, the rest patched off, then all together. Learned values
went to a throwaway keychain through `/usr/bin/security`, as on a Mac in use. Injection checks were off, as the user
runs them; known values from the environment and keychain were left out, as before. Time is each output's fastest of
3 passes, each pass from fresh state, against the hook with the table rule and every arm off (arm 0's rules); run on
2026-12-14 from 10:55 to 10:57, load average 2 to 6.

| Arm | Target | Target recall, real / prototype | Secrets, real / prototype | Negatives redacted, real / prototype | Added p95 ms, real / prototype | Real p95 at 10 KB and over | Bar |
|---|---|---|---|---|---|---|---|
| 0 base (table rule and every arm off) | leak | 9/344 / 9/344 | 173 / 173 | 14 / 14 | 0.00 / 0.00 | 0.0 | - |
| 1b | leak | 104/344 / 104/344 | 268 / 268 | 14 / 14 | 0.03 / 0.03 | 0.7 | passes |
| 1b+2 learn | leak | 124/344 / 124/344 | 288 / 288 | 14 / 14 | 25.67 / 0.03 | 27.7 | passes |
| 1b+3 files | leak | 130/344 / 130/344 | 294 / 294 | 14 / 14 | 0.08 / 0.03 | 0.1 | passes |
| 1b+2+3 learn+files | leak | 150/344 / 150/344 | 314 / 314 | 14 / 14 | 26.37 / 0.03 | 27.3 | passes |
| 1b+5a read outside-written | read | 7/36 / 7/36 | 275 / 275 | 14 / 14 | 0.03 / 0.04 | 0.8 | passes |
| 1b+6 learn+encodings | encoding | 42/42 / 42/42 | 315 / 315 | 14 / 14 | 26.64 / 0.03 | 31.6 | passes |
| 1b+7 personal data | pii | 38/50 / 38/50 | 268 / 268 | 14 / 14 | 0.05 / 0.04 | 3.1 | passes |
| 1b+8 password hashes | hash | 21/21 / 21/21 | 289 / 289 | 14 / 14 | 0.05 / 0.04 | 4.9 | passes |
| 1b+9 json name/value | name-value | 15/15 / 15/15 | 288 / 288 | 14 / 14 | 0.04 / 0.03 | 1.0 | passes |
| 1b+10 bare values | bare-value | 24/24 / 24/24 | 292 / 292 | 14 / 14 | 0.04 / 0.03 | 0.6 | passes |
| 1b+all but 5a | leak | 159/344 / 159/344 | 412 / 412 | 14 / 14 | 27.74 / 0.06 | 38.5 | passes |
| 1b+all | leak | 159/344 / 159/344 | 419 / 419 | 14 / 14 | 26.59 / 0.07 | 38.1 | passes |

- **Recall and false redactions match the prototypes on every arm**: the same secrets, the same personal data and
  the same 14 negatives (arm 0's own Terraform marker). The prototypes' numbers here come from a fresh `score` run
  with `--rules-ref bb991a2`, which reproduces the committed table for arms 0, 1, 1b and 1b+cheap exactly.
- **5a passes on top of 1b and every other arm**: Read 0 to 7 of 36, no negative added, so it is in. Its real cost
  is a Python start for each Read of a file an outside command of the session saved (about 100 ms through the
  launcher), which the in-process run above leaves out: 17 of 20,000 real outputs in the replay below.
- **The added time is the keychain.** A session that has learned a value reads its list on each later output (one
  `security` call, 12 to 15 ms) and writes it when an output adds a value (20 to 23 ms); the prototypes kept the
  list in memory. That puts the learning arms' p95 at 26 to 28 ms, under the 100 ms bar.

### The learned list in the keychain

`harness.py learned`, on 2026-12-14 at 11:08, throwaway keychain, fake values, fastest of 9 reads and 5 writes. The
list is one generic password per session (service `coding-agent-guard learned values`, the session as account),
written through `security -i` so no value sits in a command line. A `security -i` line holds 4,096 characters and
the value goes as hex, so the list is capped at 1,800 bytes of JSON, about 100 values, oldest dropped first; its
cost stays flat up to the cap. The known-values path (`credential_manager_filters`: a dump of the keychain, then a
read per item) grows with every item: one item per learned value would cost every output 100 ms at 38 values and
228 ms at 100.

| Values offered | Kept | Bytes | Read ms | Write ms |
|---|---|---|---|---|
| 1 | 1 | 14 | 13.3 | 22.5 |
| 10 | 10 | 159 | 12.9 | 21.1 |
| 50 | 50 | 857 | 13.6 | 23.1 |
| 100 | 100 | 1760 | 12.8 | 22.4 |
| 300 | 100 | 1797 | 14.2 | 21.2 |

| Items, one per value, read as known values are | Read ms |
|---|---|
| 10 | 41.3 |
| 38 | 100.0 |
| 100 | 227.7 |

With the list full, the output rules take 0.56 ms at 1 KB, 5.0 ms at 10 KB and 52 ms at 100 KB of pipe-heavy filler,
against 0.43, 4.1 and 43 ms with no learned value.

### Replay of real tool outputs

`harness.py replay`, on 2026-12-14 from 11:00 to 11:04: the 20,000 newest tool outputs the output hooks take (18,332
Bash, 1,586 Read, 53 MCP, 29 web) from the 640 transcripts the workspace's sessions wrote in the 7 days before, each
run through the hook in this process with the old rules (arm 0) and the new (every arm), fastest of 3, learned
values in memory, never the keychain. Counts and shapes only.

- **Time:** the rules' own p50 / p95 / p99 went from 0.55 / 2.83 / 5.35 ms to 0.65 / 4.28 / 11.33 ms. With the
  keychain added at its measured cost (12 ms a read, 20 ms a write), the added time is 12.1 ms at p50, 12.9 ms at
  p95 and 32.0 ms at p99: 15,422 of the 20,000 outputs came in a session that had learned a value and so read the
  list, and 152 wrote it.
- **What the new rules redact in real output:** e-mail addresses in 245 outputs (640 person-like addresses, 68 bot
  ones, 2 `git@host`), values learned earlier in 359 (mostly e-mail addresses, then passwords, then bare values),
  phone numbers in 27, bare values in 13, password hashes in 2, a table cell under 1b in 2 (arm 1: 4), and 1 Read
  of a saved file of the 17 seen.
- **Shapes that look like false redactions**, counted on the same outputs: of 14 phone matches in shell output, 4
  follow a clock time (a git timezone offset such as `+0100` before a hash that starts with digits) and 8 another
  number or date; of 55 bare-value lines, 13 come from a command that uses a secret-named variable without printing
  it (`curl -H "Authorization: Bearer $TOKEN" … | jq`). The corpus has neither shape, so the bar did not see them;
  learning then carries such a value through the session (140 later hits came from values first redacted as bare).

### Phone and bare-value rules tightened

Both rules were narrowed on 2026-12-14 after the replay above, and measured again on the 20,000 newest outputs of the
623 transcripts written in the 7 days before 12:16, this session's own left out (its masked shape printouts read as
phone numbers). False redactions, counted by shape:

| Rule | Before: outputs / matches | False | After: outputs / matches | False |
|---|---|---|---|---|
| Phone numbers | 18 / 33 | 32: 25 a `+` inside a word, version or base64, 7 a country code starting with 0 (git and ISO offsets such as `+0100`, the `+000 000 0000` placeholder) | 1 / 1 | 0 |
| Values printed bare | 8 / 35 lines | 35: every one a secret-named variable used, not printed (6 outputs of `echo "key=${KEY:+set}"` set-checks, 2 of a header in a command) | 0 / 0 | 0 |

- **Phone numbers** now need no word, `+`, `/`, `=` or `.` before the `+` and no word character after the number, a
  country code that does not start with 0, and, for a match that starts like a timezone offset (`+1100`, `+01:00`),
  no date or clock time within 40 characters before it on its line. The one match left is a phone-shaped string in
  JSON.
- **Values printed bare** now need the value printed: `printenv NAME`, `$NAME` or `${NAME}` given to `echo`,
  `printf`, `print`, `Write-Output` or `Write-Host`, or a PowerShell statement that is `$env:NAME` or
  `GetEnvironmentVariable('NAME')` alone; `${NAME:+x}` and `${#NAME}` do not count, nor do heredoc lines or a store
  read inside `$( )`.
- **Assignments across a line end** (a rule from 0.1.27 on): `api_key=` with nothing after it took the next line as
  its value, so `echo "api_key=${KEY:+set}"; date` hid the time; in JSON-escaped text (the name, `=`, then a
  backslash and an n) it took the rest of the string. Name and value now share a line, and an escaped `\n` or `\r`
  ends a value as a real one does (`\t` too, outside quotes). On the same outputs: 1 such value before (a
  7-character line under a `key:`), none after; the base rules' redactions went from 35 to 34. Again at 12:41, on
  the 20,000 newest outputs of 829 transcripts: 17 values crossed a real line break before (every one of the base
  rules' 17 redactions there, under names such as `key:` at a line's end), none after. No output held an escaped
  break; that case came from the push scan of this change's own test file, which 0.1.28 blocked.
- **E-mail patterns** start only where a run of address characters starts. Tried inside a run, the anonymizer's
  pattern took 2.5 s on the 32,500-character text of `test_server`'s judge-window test, which timed out its 5 s
  request under load (1 run in 7 on 2026-12-14); now 38 ms at 100,000 characters, with the same matches.
- **Corpus:** recall and false redactions unchanged on all 13 real-hook arms (personal data 38 of 50, bare values 24
  of 24, the same 14 negatives).

## What this does not measure

- **Real traffic.** Every case is generated, so the rates describe this corpus: its mix of sources and its
  negatives, which are secret-ish on purpose. A real false-redaction rate needs real outputs, and those can hold
  real secrets; only counts on real files appear here (the prefilter pass rates, and arm 1's author's Markdown
  count).
- **The known-values rule** (environment variables and keychain entries): no fake value is in either.
- **Prompt tuning.** One prompt, written before the first run; a tighter prompt might cut the 4B model's false
  redactions, and was not tried.
- **Reasoning in the models.** Servers ran with reasoning off; the harness kept no token counts, so whether
  gemma's slow empty answers were hidden reasoning or padding inside the JSON was not checked.
- **Read redaction's side effects.** Arm 5 would change what Read shows, which Edit relies on for exact bytes.
  Measured only for recall, false redactions and the Python start it adds.
- **Model recall on the largest outputs at full speed.** The 60 s budget cuts what a model reads of a 50 KB or
  200 KB output, so its recall on those 12 outputs depends on how fast it ran; gemma's and the 9B model's ran
  at low charge.
- **The hook end to end.** Latency is the hook handler's own time in this process; Python's start and the launcher
  are the same for every arm except Read (arm 5), where the Python start is added. Whether Claude Code shows Claude
  a Read output the hook replaced was not tried in a real session: its hooks page says `updatedToolOutput` works for
  built-in tools and says nothing of Read.

## Rerun

```sh
python bench/secrets/corpus.py --out .cache/bench/secrets/corpus.jsonl
llama-server -m <model.gguf> --host 127.0.0.1 --port 18431 --offline --no-webui --no-slots -c 8192 -np 1 \
    --cache-ram 0 --reasoning off
python bench/secrets/harness.py llm --corpus .cache/bench/secrets/corpus.jsonl --name <model> \
    --url http://127.0.0.1:18431 --out .cache/bench/secrets/llm
python bench/secrets/harness.py score --corpus .cache/bench/secrets/corpus.jsonl --base-ref 'bb991a2^' \
    --llm <model> --llm-dir .cache/bench/secrets/llm --gate-share external=0.176 --out bench/secrets/results.json
python bench/secrets/harness.py report --results bench/secrets/results.json
python bench/secrets/harness.py lookup --out bench/secrets/lookup.json
python bench/secrets/harness.py score --corpus .cache/bench/secrets/corpus.jsonl --base-ref 'bb991a2^' \
    --rules-ref bb991a2 --out .cache/bench/secrets/score-real-arms.json
python bench/secrets/harness.py real --corpus .cache/bench/secrets/corpus.jsonl --work <scratch folder> \
    --prototype .cache/bench/secrets/score-real-arms.json --out bench/secrets/real.json
python bench/secrets/harness.py learned --work <scratch folder> --out bench/secrets/learned.json
python bench/secrets/harness.py replay ~/.claude/projects/<workspace> --days 7 --out bench/secrets/replay.json
```

`results.json` holds every arm's numbers, recall per source and shape, the negatives each arm redacts and the
bar's verdict; `lookup.json` the lookup timings. Neither holds a value.

## Secret judge

Measured on 2026-12-15 from 12:18 to 12:37, an M5 Pro, 24 GB, on mains power. The question: can a small model on
this machine clear the values the secret-name and table rules (the GENERIC kinds) take for passwords when they
are notes about a secret, without clearing a real one?

**Candidates.** `secret_judge_bench.py candidates` keeps each distinct GENERIC match the output rules make, as the
judge reads it (key, value, the rest of its line up to 120 characters before and 80 after): 287 in the generated
corpus (284 overlap a true secret, 3 do not: a Terraform plan's `(sensitive value)`), 56 in 64 hand-written lines
(`judge_cases.py`: 28 notes such as a shared account or a rotation date, 28 secrets, passphrases of plain words
among them; the rules let 6 more notes through and do not match 2 of the secret lines) and 28 in 32 held-out lines
written before the prompt was tuned (12 notes, 16 secrets; the rules let 4 more notes through). Rules at `f83d104`,
whose prose rule is part of those let through.

**Method.** Each model runs in the process through llama-cpp-python 0.3.38 (Metal), thinking off, and is asked
"could the value be the secret itself?"; the share of yes in its yes/no answer decides. The prompt was tuned once
on the hand-written lines: a first wording that asked "is the value a real secret?" let gemma-4-E4B clear 2 to 4
of 28 hand-written passphrases at every threshold that cleared notes, and Qwen3.5-4B clear 2 notes of 32 at the
threshold that kept every secret. The threshold for each model was fixed before the held-out set was scored.
Time is per match in the process; footprint is what the memory watchdog measures, peak resident counts the mapped
model file.

| Model (GGUF) | File | Lowest yes on a real secret | Real secrets cleared | Notes cleared | p50 / p95 ms | Peak resident / footprint |
|---|---|---|---|---|---|---|
| Qwen3.5-4B Q4_K_M (ggml-org), below 0.25 | 3.03 GB | 0.59 | 0 of 328 | 33 of 43 (corpus 1/3, hand 20/28, held 12/12) | 144 / 200 | 3.3 GB / 308 MB |
| gemma-4-E4B-it Q4_0 (ggml-org), below 0.03 | 4.59 GB | 0.094 | 0 of 328 | 36 of 43 (corpus 0/3, hand 24/28, held 12/12) | 90 / 123 | 4.9 GB / 394 MB |
| Qwen3.5-2B Q4_K_M (unsloth) | 1.28 GB | 0.455 | 0 below 0.25; 1 below 0.5 | 0 below 0.25 | 62 / 85 | 1.5 GB / 250 MB |
| Qwen3.5-0.8B Q8_0 (ggml-org) | 0.83 GB | 0.633 | 0 below 0.5 | 8 below 0.5, 0 below 0.25 | 34 / 45 | 1.1 GB / 245 MB |

**Verdict: Qwen3.5-4B Q4_K_M at 0.25, wired in.** It clears no real secret and 33 of 43 notes, and its lowest yes
on a real secret (0.59, a release note's `demo / <password>`) sits well above the threshold; at 0.5 it would clear
40 of 43 with the same margin cut to 0.09. gemma-4-E4B clears 3 more notes and is faster, but two hand-written
passphrases score 0.094 and 0.26, the first about three times its threshold, and it takes 1.5 GB more file. The
2B model's notes and secrets overlap (a secret at 0.455, half the notes above 0.49); the 0.8B model clears 8 of
43 notes at 0.5 with a secret at 0.63, too few to pay for a model.

End to end on 2026-12-15 at 12:36, the real hook (`guard.py out` and `in`, 7 runs each) against `server.py
--secret-judge-model` on 127.0.0.1: a commit message with one note passed (0.23 s p50, 0.06 s with the judge off),
the same with a `user / password` line stayed blocked, the note in a command's output was left unredacted, and the
log held `cleared` and `kept`, never a value. The server held one socket, its loopback listener, and a 243 MB
footprint.

**Not measured:** real notes from the user's own commits and tickets (the notes here are hand-written, 43 of
them); passphrases in other languages; a GGUF other than these four.

```sh
python bench/secrets/secret_judge_bench.py candidates --corpus .cache/bench/secrets/corpus.jsonl \
    --out .cache/bench/secrets/judge/cands.jsonl
<venv with llama-cpp-python>/bin/python bench/secrets/secret_judge_bench.py run \
    --cands .cache/bench/secrets/judge/cands.jsonl --model <model.gguf> --out .cache/bench/secrets/judge/<model>.json
python bench/secrets/secret_judge_bench.py report --cands .cache/bench/secrets/judge/cands.jsonl \
    .cache/bench/secrets/judge/*.json
```
