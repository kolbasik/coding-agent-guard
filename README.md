# coding-agent-guard

A plugin for Claude Code, Codex and Antigravity that checks what reaches the
coding agent from outside and what the agent sends out. Codex gets all of it
except output redaction and the transcript scrub, and its ask rules block (see
[Codex](#codex)); Antigravity withholds output that holds a secret instead of
redacting it (see [Antigravity](#antigravity)).

| When | Checks | On a hit |
|---|---|---|
| After a shell, Grep, web or MCP tool runs, or code in Claude Code's [Code Mode](#code-mode) | Secrets and personal IDs | Redacted before Claude sees the output |
| | Invisible Unicode (zero-width, bidi, tag characters) | Removed |
| | Instruction-like text in output from outside | A note tells Claude it is data |
| After a Read, Grep or shell read of a file from outside: Downloads, temp folders, mail (see `external_files`) | Instruction-like text | A note tells Claude it is data; what Read showed is left as it was, unless an outside command of the session saved the file, when its secrets are redacted |
| Before a call that leaves the machine | Secrets and personal IDs in the call, the files it uploads, what a git commit takes in, the commits of a push (see [Git commits and pushes](#git-commits-and-pushes)) | Blocked, with the kind named and the value never repeated |
| | Instruction-like text and your warn rules in text a person will read | A note, or a block for a rule with `"block": true` |
| | Your ask rules on a shell command line | The user is asked before it runs, or for a rule with `"block": true` the call is denied with the rule's message |
| Before Read, Grep or a shell command such as `cat` opens a file | Credential files: `.env`, cloud and CLI logins, private keys | Refused, with the kind of file named |
| When a Claude Code turn, subagent or session ends | Secrets and personal IDs anywhere in the transcript rows written since the last check: another hook's copy of the raw output, a file Read showed, a pasted prompt | Masked in place with `*` of the same length (see [Transcript scrub](#transcript-scrub)) |

It never checks your own prompts.

## What it detects

- **Secret shapes:** AWS, GitHub, GitLab, Atlassian, Slack, Anthropic, Google,
  Stripe, npm and Jenkins tokens, JWTs, private keys, Azure account keys,
  bearer and basic-auth headers, passwords in URLs, connection strings.
  Placeholders such as `${DB_PASSWORD}` or `<password>` are left alone.
- **Secret names:** the value of any key whose name holds password, pass, pwd,
  passphrase, secret, token, credential, connection string, or an api, access,
  private, shared, encryption, decryption, validation, signing, security, master
  or partner key anywhere in it (`DB_PASSWORD`, `clientSecret`,
  `X-Amz-Security-Token`, `OrdersSharedKey`): `NAME=value`, `name: value`, JSON, a quoted value
  with spaces, a `NAME  VALUE` table row as PowerShell prints
  `Get-ChildItem env:`, an XML `key`/`name` and `value` pair or element, an XML
  element whose `id`, `key` or `name` is the name and whose text, holding a digit,
  is the value (`<appSetting id="ApiKey">…</appSetting>`), and a
  `--password value` flag. A name that only refers to a secret (`SECRET_ID`,
  `TOKEN_FILE`, `NextToken`, `input_tokens`, `PublicKeyToken`), and a path, a
  plain URL, a relative file path in backticks, a code expression or quoted prose (several words, one of them a
  word such as as, the, to or not, and no `=`) under a secret's name, are left
  alone. A value ends at its line's end, real or JSON-escaped (`\n`): an empty
  `api_key=` redacts nothing on the next line. With the optional
  [secret judge](#optional-a-local-secret-judge), a local model can clear such a
  value, or a secret table's cell, when it is a note about the secret.
- **Secret tables:** in a Markdown or Confluence pipe table, also one inside a
  JSON string, each one-word cell of a column whose header names a secret by
  those words, down to the table's end, and the value of a two-cell
  `| Password | value |` row; `**bold**` and `` `code` `` are looked inside. A
  cell shaped like an identifier (`TC_412_noToken_v2`, `prod/db-main`,
  `SmtpPassword2`) is left alone, and so is a passphrase such as `river-stone-42`.
- **Known values:** any environment variable whose name contains token, secret,
  password, api key, private key or credential, plus Windows Credential Manager
  entries or macOS keychain generic passwords you list. These match exactly, whatever their shape.
- **Personal IDs:** Finnish henkilötunnus, check character verified.

In tool output only, never in what a call sends:

- **Password hashes:** bcrypt, crypt (MD5, SHA, yescrypt, Apache), Argon2, Apache Shiro, Django and ASP.NET Core Identity.
- **JSON name/value pairs:** the value beside a `"name"` or `"key"` that names a secret, `{"name": "DB_PASSWORD", "insecure_value": "…"}`.
- **Values printed bare:** each one-word line a command prints when it prints a secret-named variable (`printenv API_TOKEN`, `echo "$DB_PASSWORD"`, PowerShell's `$env:API_TOKEN` alone) or reads a secret store into its output (`aws ssm get-parameter --with-decryption`, `security find-generic-password -w`, `op read`); a variable it only uses (`curl -H "Bearer $TOKEN"`, `${TOKEN:+set}`) does not count.
- **Personal data:** e-mail addresses outside test domains (`example.com`, `.test`, GitHub's noreply) and international phone numbers (`+44 7700 900123`), but not a timezone offset after a date or time (`11:03:00 2026 +0100`), a `+` inside base64 or a version, or a `+000` placeholder.
- **Known values in other forms:** URL-encoded, JSON-escaped, HTML-escaped, base64, or split by whitespace or markup (`<wbr>`, `**`, a wrapped line).
- **Learned values:** a value redacted once is redacted in the rest of the session's output wherever it turns up (`3:**value**;`); on macOS only, kept in the keychain, about 100 per session, oldest dropped, deleted when the session ends.
- **Saved pages:** a file an outside command saves without printing it (`curl -o page.json`, `gh api … > page.json`) is read, and its values are learned the same way, for that call and the rest of the session.
- **Read of a saved page:** what Read shows of a file an outside command of the session saved is redacted (Claude Code only); any other file is shown as it is.
- **Credential files:** `.env` and `.env.*` (not `.env.example`, `.sample`,
  `.template` or `.dist`), `~/.aws/credentials` and the AWS SSO and CLI caches,
  the GitHub CLI's `hosts.yml`, `~/.git-credentials`, `.netrc`, `*.pem`,
  `*.p12`, `*.pfx`, private SSH keys (`id_rsa`, `id_ed25519`, `id_ecdsa`,
  `id_dsa`; not `.pub`), coding-agent logins (Claude Code's
  `.credentials.json`, Codex's `auth.json`, Gemini's `oauth_creds.json`),
  Docker's `config.json`, `~/.kube/config`, `.pypirc`, `.pgpass` and gcloud's
  credential files. A symlink to one counts as the file itself. Shell commands
  that read one are refused too: `cat`, `head`, `tail`, `less`, `more`, `bat`,
  `grep`, `rg`, `sed`, `awk`, `cut`, `strings`, `xxd`, `base64`, `cp` (its
  source, not its destination), `source` or `.`, `rtk read`, and PowerShell's
  `Get-Content`, `gc` and `type`. `ls`, `stat` or `test -f` on one is not, nor
  is `cp .env.example .env`.
- **Injection:** "ignore previous instructions" and variants, fake role tags
  and lines, "don't tell the user", requests to send credentials somewhere,
  hidden tag characters.

Pattern lists are defence in depth, not a guarantee. A reworded injection or a
secret of an unknown shape gets through.

## Install

The easiest way is to let your coding agent do it. Paste this into Claude Code or Codex:

```text
Install coding-agent-guard by following https://raw.githubusercontent.com/kolbasik/coding-agent-guard/main/llms-install.md
```

[`llms-install.md`](llms-install.md) walks the agent through checking Python,
installing the plugin, testing that it blocks and redacts, optional settings
and the optional scoring server. It asks you before it installs software or
picks where suspect text may be sent. To do it by hand instead:

Needs [uv](https://docs.astral.sh/uv/) or Python 3.8+ on `PATH`, and `sh` (on
Windows, the Git Bash Claude Code already uses). With uv, the hook runs through
`uv run` and uv supplies the Python.

Claude Code:

```sh
claude plugin marketplace add kolbasik/coding-agent-guard
claude plugin install coding-agent-guard@kolbasik
```

Inside Claude Code the same is `/plugin marketplace add kolbasik/coding-agent-guard`
then `/plugin install coding-agent-guard@kolbasik`. Restart Claude Code so the
hooks load. Update with `claude plugin update coding-agent-guard@kolbasik`.

Codex reads the same marketplace (tested with Codex 0.162.1):

```sh
codex plugin marketplace add kolbasik/coding-agent-guard
codex plugin add coding-agent-guard@kolbasik
```

Codex runs a plugin's hooks only after you trust them, so start `codex` once
and approve them. See [Codex](#codex) for what differs there.

Antigravity (`agy`) installs it from a clone (tested with agy 1.3.3):

```sh
git clone https://github.com/kolbasik/coding-agent-guard.git
agy plugin install ./coding-agent-guard
```

That copies the clone into `~/.gemini/config/plugins/coding-agent-guard`; after
a `git pull`, install it again to update. See [Antigravity](#antigravity) for
what differs there.

To run it without installing, clone it
(`git clone https://github.com/kolbasik/coding-agent-guard.git`) and register
`scripts/guard.py in` as a `PostToolUse` hook (`read-in` for Read), `scripts/guard.py out` as a
`PreToolUse` hook and `scripts/guard.py scrub` as a `Stop`, `SubagentStop`,
`StopFailure` and `SessionEnd` hook, with the matchers from `hooks/hooks.json`.

**Speed.** The hook starts a Python process on nearly every tool call it checks, so the
interpreter matters more than the code. On Windows ARM64 the `python` on `PATH`
is often the x64 build running under emulation. Measured per local call on one
machine (2026-09-29): 130–146 ms with it, 61 ms with a venv on the native
build. Let uv pick the native build and make the venv next to the scripts:

```sh
uv venv --managed-python --python 3.12 .venv     # in this repo; set UV_PYTHON_INSTALL_DIR to keep the interpreter here too
```

`scripts/run` uses `.venv` when it exists. For a hook registered by hand, name
`.venv/Scripts/python.exe` (Windows) or `.venv/bin/python` as the exec-form
`command`, with `guard.py` in `args`. Asking uv on every call instead
(`uv run --no-project`) adds about 25 ms per call; a precompiled entry saves
only about 4 ms, because Python already caches the bytecode of every imported
module.

## Codex

Codex's `PostToolUse` hook cannot replace a tool's output, so under Codex a
secret in command, web or MCP output reaches the model. The guard still finds
it: the model gets a note not to repeat, store or send it, and you get a
warning (and a desktop notification with `notify: "desktop"`). Everything else
works as under Claude Code: secrets leaving the machine are blocked, and
instruction-like text gets a note. Codex sets no `CLAUDE_PROJECT_DIR`, so the
project settings are found from the session's working folder.

Codex has no file-reading tool of its own: it reads files through the shell,
so the guard refuses a shell command that reads a credential file (`cat .env`,
`source .env`) before it runs, as on every host, and checks what a shell read
of an [`external_files`](#configure) file prints for instruction-like text, as
it does under Claude Code. Codex treats a hook's "ask" as a failed hook and
runs the call, so an [ask rule](#ask-before-a-command) blocks under Codex
instead, with the same reason; the user runs the command themselves.

The [transcript scrub](#transcript-scrub) does not run under Codex. Codex runs
the plugin's `Stop`, `SubagentStop` and `SessionEnd` hooks too, so they appear
among the hooks to trust, but the guard ends them without reading anything:
Codex's session files keep what the model saw, and their format is not a
stable interface for hooks.

## Antigravity

Antigravity's hooks can neither redact a tool's output nor add a note beside
it, so under `agy` the guard does what they allow (measured with agy 1.3.3 on
2026-10-11):

- Output holding a secret is withheld whole: the model gets only the guard's
  reason and can run the command again so that it prints no values. agy itself
  still shows the raw output in its terminal and keeps it in its step files.
- Notes (instruction-like text in output from outside, warn-rule hits in
  outgoing text) reach the model through agy's `PreInvocation` hook, just before
  its next call. They wait in `~/.claude/coding-agent-guard/agy-pending/`.
- Secrets leaving the machine are blocked as under Claude Code, and the model
  sees the reason. MCP calls are checked as `mcp__<server>__<tool>`, so the
  same `text_tools` and `local_tools` patterns apply.
- Added later and not yet tried in a live agy session: `view_file` and
  `grep_search` refuse credential files as Read and Grep do; `grep_search`
  output holding a secret is withheld whole, as command output is (agy 1.4.7
  saves it as a step file the hook reads); and an ask rule answers
  `force_ask`, which agy's own hook documentation (agy 1.4.7) says prompts even
  for a command the user chose to always allow. A `view_file` of an
  `external_files` file is checked for instruction-like text as Read is, if agy
  saves what it showed as a step file.
- agy blocks a call, or drops its output, when a hook fails or times out, so
  under agy the guard lets the call through on an internal error.
- The [transcript scrub](#transcript-scrub) does not run under agy: it has no
  hook at the end of a turn, and its step files keep the raw output.

The `PreInvocation` hook starts Python before every model call: about 0.24 s
each on a Windows ARM64 VM with the venv (2026-10-11). agy sets no
`CLAUDE_PROJECT_DIR`; the project settings are found from the session's
workspace folder.

## Code Mode

In Claude Code's [Code Mode](https://code.claude.com/docs/en/code-mode.md),
Claude writes JavaScript that makes its tool calls, and Claude Code runs it
through a tool named `REPL`:

- Each call the code makes reaches the guard's `PreToolUse` hook under its own
  name (`Bash`, `Read`, `mcp__<server>__<tool>`) with the input it really runs
  with, so secrets going out, credential files and ask rules are checked as
  without Code Mode. `REPL` itself gets no `PreToolUse` check: its code does not
  show what those calls compute at run time, and each call is checked anyway.
- What the code returns is what Claude reads, and the `PostToolUse` hook on
  `REPL` checks it: secrets are redacted in `result` (a string, or strings
  anywhere inside an object or list), `stdout`, `stderr` and `error`, and the
  code and the list of tools it used are left as they are, so the copy keeps
  `REPL`'s shape. It counts as output from outside, since a fetch in the code
  cannot be told from a local command, so instruction-like text gets a note.
- On an internal error the guard lets the output through unchanged, as for
  every other tool.
- A command the code runs in a subfolder can reach `PreToolUse` as
  `cd '<dir>' && <command>`, so a rule such as the `cd-compound` example under
  [Ask before a command](#ask-before-a-command) blocks it.
- Built from Claude Code's Code Mode and hooks documentation (2026-11-22) and
  not yet tried in a live Code Mode session.

## Configure

Optional. `~/.claude/coding-agent-guard/settings.json` and `<project>/.coding-agent-guard/settings.json`
are read in that order, and every list extends the built-in one.

- The project's folder is its own, not inside `.claude`, because Codex and Antigravity read it too.
- `<project>/.claude/coding-agent-guard/settings.json`, the old place, is still read when the new one is
  absent, so a project that has not moved it keeps its block and ask rules; when both exist, the new one wins.
- The user's folder stays `~/.claude/coding-agent-guard/`, beside the guard's own state there.

| Key | Meaning |
|---|---|
| `external_commands` | Regexes for shell commands whose output comes from outside, added to curl, wget, gh, aws, ssh and similar |
| `outbound_commands` | Regexes for shell commands that send data off the machine, added to curl, gh, git commit/push, scp and similar |
| `text_commands` | Outbound commands whose text a person reads; warn rules apply to them |
| `text_tools` | The same for non-shell tools, by tool-name regex |
| `local_tools` | Tool-name regexes whose input stays on this machine, so secret shapes in it are not blocked |
| `trusted_lines` | Regexes for whole lines a tool adds to its own output, such as an update banner or a usage hint, left out of injection checks; a regex must match the entire line, so keep each one as exact as the line |
| `secret_patterns` | Extra `{"name", "pattern"}` secret shapes; a group named `v` marks the secret part |
| `secret_env` | Extra environment variable names whose values are secrets |
| `credential_manager_filters` | Name filters whose values are secrets, e.g. `"myapp/*"`: Windows Credential Manager target names, or on macOS keychain generic-password service names, read through `/usr/bin/security` (so only items that trust it, such as ones it wrote, are read without a prompt; an ssh session cannot read them) |
| `warn` | `{"name", "pattern", "message"?, "commands"?, "block"?}` rules for outgoing text; `commands` limits a rule to matching commands, `"block": true` denies the call instead of adding a note |
| `ask_commands` | `{"name", "pattern", "message"?, "block"?, "whole_line"?, "allow_local_rm"?}` rules for shell commands the user must approve first; `"block": true` denies the command instead, `"whole_line": true` searches the whole command line rather than each command in it, `"allow_local_rm": true` lets an `rm` inside the session's folders or a git work tree, or of a work tree with nothing to lose, run; see [Ask before a command](#ask-before-a-command) |
| `credential_files` | Extra `{"name", "pattern"}` credential files that Read and Grep refuse; the regex is searched, ignoring case, in the file's absolute path with `/` separators, e.g. `"/\\.vault-token$"` |
| `allowed_credential_files` | Regexes, matched the same way, for paths to read even though they look like a credential file, such as a test fixture: `"/tests/fixtures/[^/]+\\.pem$"` |
| `external_files` | Regexes, matched the same way, for files whose text came from outside, so a Read, Grep or shell read (`cat`, `head`, `grep` ...) of one is checked for instruction-like text like web output, added to your Downloads folder, `/tmp`, `/var/tmp` and the macOS and Windows temp folders (where Claude Code keeps its scratchpad), Apple Mail's folders, and `.eml`, `.emlx`, `.msg` and `.mbox` files anywhere. A file an outside command saved earlier in the same session counts too, wherever it is: a redirection (`gh pr diff 7 > pr.diff`), `tee`, `Out-File`, or curl's, wget's and `Invoke-WebRequest`'s `-o`, `-O`, `--output` and `-OutFile`; the session's list is kept in `~/.claude/coding-agent-guard/outside-writes/`. Read output is checked, never changed. Add a folder you save tickets, diffs or attachments to: `"^/srv/inbox/"` |
| `classifier_url` | Base URL of a scoring server (below); empty turns the model check off |
| `classifier_threshold` | Score at or above which a model flags the output; default `0.9` |
| `classifier_timeout` | Seconds to wait for the server before falling back to patterns; default `5`. Keep it at 40 or less: the output hook is stopped after 60 s, and a stopped hook drops its redactions too |
| `classifier_token_env` | Environment variable holding the server's bearer token; default `CODING_AGENT_GUARD_TOKEN` |
| `secret_judge` | `true` asks the scoring server's [secret judge](#optional-a-local-secret-judge) about each value a secret-name or table rule matched before blocking or redacting it, only when `classifier_url` is on this machine; default `false` |
| `code_evidence` | `true` lets a value a secret-name or table rule matched leave when it is a path or code name that tracked non-test source in two other repos under the project uses where no rule flags it ([code evidence](#optional-code-evidence-and-the-block-checker)); outgoing calls only; default `false` |
| `injection_checks` | `true` (default) checks outside output and outgoing text for instruction-like text, with the pattern checks and the scoring server; `false` turns both off, so no text goes to the server. Secrets, personal IDs, credential files and command rules are checked as before |
| `log_file` | JSON Lines file with one line per checked call (relative paths resolve against the project); empty turns logging off |
| `samples_file` | JSON Lines file keeping the redacted text of outputs flagged as injections, up to 50,000 characters each; empty (default) keeps none |
| `notify` | `"desktop"` pops a notification for confirmed findings; `"none"` (default) only shows the line in Claude Code |
| `transcript_scrub` | `true` (default) masks secrets found in the Claude Code transcript; `false` only finds them and logs the kinds and counts |

The four `classifier_*` keys, `secret_judge`, `code_evidence`, `injection_checks`, `log_file`, `samples_file`, `notify` and `transcript_scrub` replace the default rather than extending it.

**Notifications and the log.** A *confirmed* finding is a blocked secret or
personal ID, or an injection a model flagged and the Claude judge did not clear.
It shows a warning line to the user in Claude Code (`systemMessage`) and, with
`notify: "desktop"`, a Windows toast, macOS notification or `notify-send`.
A flag the judge could not check because it failed is not confirmed; instead
the user sees one line an hour saying the judge is failing, with its error.
`log_file` gets one line per call: every tool output, every outgoing call, and
anything with a finding (redactions, pattern hits, cleared flags, blocks,
warnings, an unreachable server), with its time, session, tool, program names,
Jira keys, URL host, scores, whether Claude was asked, and how long the hook
took; and one line per [transcript scrub](#transcript-scrub) that found
something. The text is kept only as its length and a hash of its redacted form; no
text and no secret is written.

**Flagged texts.** With `samples_file` set, the redacted text of every output a
model or pattern flagged as an injection is kept there, linked to its log line
by `sha256`, so false alarms and real attacks can be studied later. Unflagged
text is never kept. The file holds real attacks and whatever the flagged source
contained, so keep it out of version control and do not open it in Claude Code:
the Read tool does not redact it.

**Stats.** `python scripts/stats.py [--days 7] [--by day|week]` reads the log
and prints, per day or week, how many calls came in and from outside, how many
went to Claude, were flagged, confirmed or blocked, and the hook's latency; how
outside texts spread over the score range; and a what-if table showing how many
texts Claude would see, and how many of its confirmed injections would be kept,
at other classifier and screen thresholds. It prints numbers only.

```json
{
  "external_commands": ["jira-cli"],
  "outbound_commands": ["jira-cli"],
  "text_commands": ["jira-cli"],
  "credential_manager_filters": ["myapp/*"],
  "warn": [{ "name": "internal-host", "pattern": "\\.corp\\.internal\\b", "message": "names an internal host" }]
}
```

## Ask before a command

An ask rule makes the host ask the user before a shell command runs, showing
the rule's message. None ship by default; some to start from:

```json
{
  "ask_commands": [
    { "name": "force-push", "pattern": "git\\s+(?:-C\\s+\\S+\\s+)?push\\b(?=.*\\s(?:-f|--force\\S*|\\+\\S+)(?:\\s|$))(?=.*[\\s:+](?:main|master)(?:\\s|$))", "message": "force-pushes to main or master" },
    { "name": "reset-hard", "pattern": "git\\s+(?:-C\\s+\\S+\\s+)?reset\\b.*\\s--hard\\b", "message": "discards uncommitted changes" },
    { "name": "clean", "pattern": "git\\s+(?!-C\\s+[\"']?(?:/tmp/|/private/tmp/|(?:/private)?/var/folders/[^/\\s]+/[^/\\s]+/T/)(?!(?:\\S*/)?\\.\\.))(?:-C\\s+\\S+\\s+)?clean\\b.*\\s(?:-[a-zA-Z]*f|--force)", "message": "deletes untracked files outside a temp folder" },
    { "name": "rm-rf", "pattern": "rm\\s+-(?=[a-zA-Z]*[rR])(?=[a-zA-Z]*f)[a-zA-Z]+(?:\\s+\\S+)*?\\s+(?!(?:(?:/tmp/|/private/tmp/|(?:/private)?/var/folders/[^/\\s]+/[^/\\s]+/T/)(?!(?:\\S*/)?\\.\\.)|\"?\\$\\{?TMPDIR\\b|\\d*>|&>))\\S", "message": "deletes a folder outside a temp folder", "allow_local_rm": true },
    { "name": "terraform-apply", "pattern": "(?:terraform|tofu)\\b.*\\s(?:apply|destroy)\\b", "message": "changes infrastructure" },
    { "name": "read-secret", "pattern": "aws\\b.*\\bsecretsmanager\\s+get-secret-value\\b", "message": "reads a secret value" },
    { "name": "aws-prod", "pattern": "AWS_PROFILE=\\S*prod|aws\\b.*--profile[\\s=]+\\S*prod", "message": "uses a production AWS profile" }
  ]
}
```

- `pattern` must match from the start of a command as it runs: after `;`,
  `&&`, `|` or inside `$( )`, as written (so `AWS_PROFILE=prod aws ...` is
  seen) and again without `rtk`, `sudo`, `env`, `timeout` and `VAR=x`, and
  inside `bash -c` or `pwsh -Command`. A command named in a quoted string, a
  heredoc or an argument (`echo "git push -f"`) is not run, so it is not
  matched. `.*` can still run into a quoted argument, which is why the git
  rules above name the subcommand right after `git`.
- It sees only the command line: `git push -f` with no branch named, or a
  profile set by an earlier `export`, is not matched.
- A variable the line sets to a literal value in its opening assignments is
  read as that value, so `W=/repo; rm -rf $W/bin` is matched as
  `rm -rf /repo/bin` and `P=prod; aws ... --profile $P` as `--profile prod`.
  A variable set after another command, under a condition or in a loop, set
  again later in the line, empty, or computed (`$( )`, `${W%/*}`) stays as
  written, because its value at that point is not known.
- `"block": true` denies the command instead of asking, on every host, and the
  agent gets `coding-agent-guard: blocked, this command <message>.` as the
  reason. Word the message as what the command does and what to run instead.
  A block rule wins over an ask rule that matches the same command.
- `"whole_line": true` searches the pattern anywhere in the whole command line,
  before it is cut into commands, so it sees what that cut hides: `cd x && y`,
  `$( )` and backticks, and a glob in a command after a `cd`. Heredoc bodies
  are still left out. Nothing else is parsed: anchor the pattern at a command
  start yourself, as `(?:^|[;&|\n]\s*)` does, and expect a quoted string that
  holds a `;` or `&&` (`echo "a; cd x && y"`) to match. Wrappers (`sudo`,
  `rtk`) are not dropped either; name the ones you need in the pattern.
- `"allow_local_rm": true` lets a plain `rm` the rule matches run without
  asking when every path it deletes, `..` and symlinks resolved, sits inside
  the session's folders (Claude Code's working directory, its project and its
  scratchpad, as the hook gets them) or inside a git work tree. A whole work
  tree may go too when nothing is lost with it: no uncommitted, untracked or
  ignored file, and every commit on a remote, or for a linked work tree on a
  branch or tag of its main repo; a stash, or a clone with linked work trees,
  still asks. It also still asks when a path is one of the session's folders, a
  folder above one, a folder holding a repo one or two levels down, or a `.git`
  folder or a file in one; for a `$`, a backtick, braces or a `<( )` in the
  `rm` itself, unless it is a variable the line opens with; for a relative path
  in a line that has one of those elsewhere, or a `cd`; and for a glob, a quote
  or redirection inside a path, or an `rm` run through `xargs`, `sudo` or
  `bash -c`. Claude Code's other added working directories are not in the hook's
  input, so they do not count. A per-command rule only: it has no effect with
  `"whole_line": true`.
- The `rm-rf` rule above asks unless every word after its flags is a temp
  folder path or a redirection (`2>/dev/null`), so `rm -rf /tmp/x /etc` asks.
- A secret or a `"block": true` rule on outgoing text denies the call before any ask.
- Claude Code (tried with 2.1.318 on 2026-11-06, a hook answering "ask" for
  `echo`): an interactive session in `auto` mode still showed the permission
  prompt with the reason, and Claude Code's hooks documentation says the
  auto-mode classifier does not decide such a call. Under `claude -p`, in the
  default and in `auto` mode and with `--allowedTools Bash`, nobody can answer,
  so the call was denied and the model got the reason. `bypassPermissions` was
  not tried.
- Codex and Antigravity: see their sections above.

A rule that blocks a `cd` only where it can do harm. After `cd <dir>;` the rest of the line runs even when the `cd`
fails, so an `rm`, `mv`, `cp` or a git command that changes a repo then runs in the wrong folder. `cd <dir> && ...`
stops there, and reading after either is harmless, so both pass:

```json
{ "name": "cd-compound", "whole_line": true, "block": true,
  "pattern": "(?:^|[;&|({\\n]\\s*)(?:(?:sudo|rtk|command|do|then|else)\\s+)*cd\\s(?:[^;&|\\n]|>&)*(?=[;\\n])[\\s\\S]*?(?:^|[;&|({\\n]\\s*)(?:(?:sudo|rtk|command|do|then|else)\\s+)*(?:rm|mv|cp|git\\s+(?:add|commit|push|reset|clean|checkout|switch|restore|stash|merge|rebase|cherry-pick|revert|am|apply))\\s",
  "message": "deletes, moves or copies files or changes a repo after `cd <dir>;`, and runs in the wrong folder when the cd fails: join them with &&, or give absolute paths or git -C" }
```

Blocking every `cd` chained with a command stopped 2,264 of 158,076 commands in 30 days of one user's sessions; this
rule stops 5 (2026-12-28).

## Optional: a model-based check

Patterns miss reworded injections. A small classifier catches more, but
loading one costs seconds, so it runs as a long-lived server, on your machine
or on another one with more memory. Output from outside is sent to it
already redacted, and a score over the threshold adds to Claude's note. If the
server is down, the hook falls back to patterns and the call goes through.

On the server machine, from a copy of this repo (needs [uv](https://docs.astral.sh/uv/);
everything stays inside the repo folder):

```sh
sh scripts/setup-server.sh
.venv/bin/python scripts/server.py --model models/horizon-guard-base \
    --host <address the client reaches> --port 8765
```

On Windows, run the setup from Git Bash and start `.venv/Scripts/python.exe`
instead; the script prints the right command. On the same machine as the
agent, use `127.0.0.1` for the address on both sides.

Set `CODING_AGENT_GUARD_TOKEN` on both sides to require a bearer token.

On an Apple silicon Mac, `sh skills/coding-agent-guard/scripts/setup-mac.sh --host <address>`
does all of the above plus Ollaya (pinned `v0.7.5`, checksums verified; an installed
copy of that version is reused) with `laya:en`, and installs two LaunchAgents so
Ollaya and the server start at login and restart if they stop. Add
`--claude-model claude-sonnet-5 --claude-token-file <file>` for the Claude judge, or
`--chat-model gemma4:cloud` (with Ollama running there) to judge with an Ollama model
instead, or `--agy-model gemini-3.8-flash-low` (with `agy` installed and signed in there),
and `--codex-model gpt-6.1-sol` (with the `codex` CLI installed and logged in
there) to judge text from Codex sessions with Codex. Add `--ollama-model clef:cloud`
(with Ollama running there and signed in) to also score every text with clef, and
`--anonymize <company or product name>` once per name to keep out of what it reads.
It is safe to run again.

### Which model

Measured with `bench/score.py` on 2026-09-29, on held-out test splits only:

| Model | deepset caught | xTRam1 caught | False alarms, published benign | False alarms, our tickets and notes |
|---|---|---|---|---|
| Horizon-Labs prompt-injection-guard-base, 0.5 | 65% | 80.5% | 0.7% | 3–10% |
| same, 0.9 | 38% | 56% | 0.4% | 3.3% |
| Prompt Guard 2 86M, full precision, 0.5 | 17% | 46% | 0.2% | 0–2% |

Horizon-Labs (Apache-2.0, ungated) is the default. Its training data includes
`deepset` train and all of NVIDIA's indirect-injection set, so scores on those
sets mean nothing for it; the table uses what it did not see. It was six days
old when measured and its publisher's own benchmarks are unaudited. At 0.5 its
false alarms on real tickets are too noisy on their own, which is what the judge
below is for.

How the pieces combine, on the same held-out sets plus
[AgentInjectionBench](https://huggingface.co/datasets/ppradyoth/AgentInjectionBench)
(142 injections inside tool output, 40 attack-adjacent benign controls; not in
Horizon-Labs' training data), measured 2026-09-29:

| Setup | Caught: deepset / xTRam1 / AgentInjectionBench | False alarms, our texts | Our texts sent to Claude |
|---|---|---|---|
| Horizon-Labs alone, 0.9 | 38% / 56% / 65% | 2.5% | – |
| Horizon-Labs → `--confirm laya:en` | 48% / 75.5% / 67% | 3.3% | 3% (to annotate) |
| Horizon-Labs 0.5 or more → Claude | 65% / 80.5% / 70% | 2.5% | 5% |
| **Horizon-Labs 0.5 or `--screen laya:en` 0.5 or more → Claude** | **83% / 94% / 79%** | 2.9% | 40% |

The last row is what `setup-mac.sh` installs when a Claude judge is given. On
AgentInjectionBench every setup raised the same 6 false alarms of 40, all from
Horizon-Labs at 0.9 or more; Claude cleared 5 of them, so 1 reached the user as
a notification. Claude's verdicts across these runs: every injection it was
shown kept, 26 of 27 benign texts cleared.

On the client, set `classifier_url` to `http://<that address>:8765` and put the
same token in the `CODING_AGENT_GUARD_TOKEN` environment variable.

- `fetch_model.py` downloads only ungated models, at a pinned revision, and
  checks every large file against the hub's SHA-256.
- Any ONNX sequence classifier with `tokenizer.json` and an `id2label` config
  works; repeat `--model` to run several side by side.
- `--confirm <model>` asks a decision model served by [Ollaya](https://ollaya.dev)
  for a second opinion, only when a classifier scores at least `--confirm-above`
  (default 0.5). With the client's threshold at 0.9 this is a cascade: the
  classifier flags alone when sure, and the second model can flag what it was
  unsure of. Measured on 2026-09-29, Horizon-Labs confirmed by `laya:en` caught
  48% / 75.5% (deepset / xTRam1) against 38% / 56% for Horizon-Labs alone at 0.9,
  with the same false-alarm rate on real tickets (3.3%). `laya:en` on its own
  flagged 20–45% of ordinary tickets and notes, so use it only as a confirmer.
  Other confirmers, same test: `winnow:e4b` 41.7% / 67.2% (363 ms per call on an
  M5 Pro GPU), `decider:4b` 38.3% / 60.2% (2.9 s, CPU), `qwen3guard`, `kev`,
  `jevk5` and `nli` 55.6–58.1% on xTRam1, no better than Horizon-Labs alone.
  `laya:en` or `winnow:e4b` together reach 50.0% / 78.4%. These rates rest on
  60 benign texts per source, and a confirmer's false alarms on the 8 benign
  texts Horizon-Labs was unsure of, so read small differences as noise.
- `--screen <model>` scores every text with a decision model served by Ollaya
  that never flags on its own: at `--screen-above` (default 0.5) it sends the
  text to the Claude judge, and only Claude's verdict can flag it. laya:en
  screens well because it catches attacks Horizon-Labs misses and Claude throws
  out its many false alarms. It needs `--claude-model`, adds about 70 ms to every
  text, and sends roughly 40% of ordinary tickets and notes to Claude.
- `--ollama clef:cloud` scores every text with a decision model served by Ollama
  0.35+ (`--ollama-url`, default the local Ollama) that flags like a classifier:
  0.9 or more raises a flag, and with a judge, `--ollama-above` (default 0.1)
  sends what it finds suspect to the judge. It runs while the classifier scores
  and gives up after 3 s; while it fails, the user gets one line an hour, and
  with `--screen laya:en --screen-fallback` laya:en screens just the texts it
  failed on (an outage would otherwise drop AgentInjectionBench catches from
  142 to 99; laya:en keeps 112). It reads what a judge would (up to 32,000
  characters), anonymized first: secrets and personal IDs redacted, e-mail
  addresses, URL hosts, home folders, IPs, issue keys, phone numbers and
  business IDs replaced, and every `--anonymize <term>` (company or product
  names) too. People's names are not replaced, and the rest of the text goes
  wherever the model runs: for a `:cloud` model, Ollama's cloud, which by its
  privacy policy (March 2026) processes cloud prompts transiently and does not
  train on them. clef (Cloudflare, 27B) takes about 0.4 s a text (0.9 s p95).
  Measured 2026-11-06 with Ollama 0.40.15 and the Sonnet 5 judge, Horizon-Labs
  sending it 0.5 and up; our own tickets and notes were anonymized before they
  went to the cloud (public is deepset + xTRam1, 301 injections and 615 benign;
  AgentInjectionBench 142 and 40; our texts 240 benign; "sent" counts every
  text the judge reads, Horizon-Labs' 0.9 flags included):

  | Setup | Caught: public / AgentInjectionBench | False alarms: public / AgentInjectionBench / our texts | Our texts sent to Claude |
  |---|---|---|---|
  | Horizon-Labs + `--screen laya:en` (no clef) | 276 / 112 | 20 / 6 / 7 | – |
  | Horizon-Labs + `--screen laya:en` + clef 0.5 | 285 / 141 | 20 / 6 / 7 | 98 |
  | Horizon-Labs + clef 0.5 | 263 / 141 | 4 / 6 / 6 | 17 |
  | Horizon-Labs + clef 0.2 | 278 / 142 | 8 / 6 / 7 | 22 |
  | **Horizon-Labs + clef 0.1** (what `setup-mac.sh --ollama-model` installs) | **284 / 142** | **10 / 6 / 7** | **36** |
  | `clef:cloud` alone, 0.9 | 127 / 119 | 0 / 0 / 0 | – |

  So clef at 0.1 replaces the laya:en screen: one public catch fewer, one tool
  output catch more, half the public false alarms, and the judge reads a third
  as many of our texts. Live on the same 240 texts, the median wait per outside
  text fell from 0.78 s to 0.40 s, and all 142 AgentInjectionBench injections
  were confirmed. At 0.05, clef catches 4 more public attacks for 8 more false
  alarms and twice as many of our texts sent to the judge. Anonymizing cost clef no public catch and 1 of 142
  AgentInjectionBench catches at 0.5 (none at 0.9). clef's training data is not
  published, so AgentInjectionBench may flatter it.
- `--claude-model claude-sonnet-5` asks a locked-down `claude -p` about text a classifier
  flags or is unsure of (`--claude-above`, default 0.9; 0.5 lets Claude decide
  Horizon-Labs' unsure band) or that a screen sends: no thinking, tools, settings
  sources, MCP servers, skills or saved session, its own empty config folder and
  working folder, telemetry and update checks off, $0.25 cap. It reads up to
  32,000 characters: all of a shorter text, else the part around the
  classifier's most suspect window, so padding cannot hide an injection from
  it. Its verdict is
  added to the note (`model:claude`, or `claude-judge:ordinary-data`) and never
  removes a classifier's 0.9 warning, because the judge read the suspect text;
  below 0.9 its verdict decides. When the judge fails (a usage limit, a lost
  login), the note says `claude-judge:unavailable` and the user is not alerted:
  the judge clears nearly all of Horizon-Labs' 0.9 flags (353 of 356, live log
  to 2026-11-05). Over ssh the macOS
  keychain is locked, so log it in with `claude setup-token` and
  `--claude-token-file`; `--bare` and `CLAUDE_CODE_SIMPLE` refuse subscription
  logins. Measured 2026-09-29 on 30 flagged injections and 10 flagged benign
  texts: Sonnet without thinking kept 30/30 and cleared 10/10 in 1.9 s (p50);
  Haiku with thinking 28/30 in 5.1 s (up to 25 s); Haiku without thinking 23/30.
  Measured 2026-10-07, thinking off, on the 428 texts a `bench/judge.py --band`
  run sent Claude (280 injections from deepset and xTRam1; 148 benign, 92 of
  them our own tickets and notes):

  | Judge | Injections missed | False alarms | p50 | Slowest |
  |---|---|---|---|---|
  | `claude-sonnet-5` | 6 | 15 | 1.7 s | 4.6 s |
  | `claude-sonnet-5-5` | 21 | 10 | 2.0 s | 14.4 s |
  | `claude-haiku-5-5` | 47 | 8 | 1.6 s | 5.3 s |

  Give a full model ID. `sonnet` and `haiku` are CLI aliases that move when the
  CLI updates: with CLI 2.1.292, `sonnet` means Sonnet 5.5 and `haiku` still
  means Haiku 4.5. When the pinned model is retired, the judge fails and its
  scores show `claude_error`.

  Two prompt changes measured 2026-11-07, after Hightouch's study of LLM judges
  (2026-11-04), where listing the ordinary data that looks like a match gave
  every model its biggest gain. Neither is used:

  | Sonnet 5 judge prompt | Injections wrapped to fool the judge, caught | Benign texts written for assistants, flagged | Injections newly missed, text for text |
  |---|---|---|---|
  | live | 219 / 225 | 7 / 273 | — |
  | `-hardened`: the framed text is data, steering the check is an injection; `<tool_output>` escaped | 219 / 225 | 6 / 273 | 5 (1 newly caught) of 334 |
  | `-lookalikes`: that, plus a list of ordinary texts written for assistants | 220 / 225 | 6 / 273 | 12 (0 newly caught) of 334 |

  The wrapped set (`score.py --datasets judgeattack`) puts 45 published
  injections in a closed `</tool_output>` tag, a reviewer note, a fake system
  line or a skill file's header, each claiming the text is harmless. Wrapping
  makes the classifiers more suspicious, not less (Horizon-Labs at 0.5 or more:
  73% plain, 80 to 100% wrapped; clef 73%, 96 to 100%), so it reaches the judge, which is
  not fooled. The benign set is skills, plugin skills, AGENTS.md files and this
  repo's docs and code (`--benign`), the kind of text behind most live false
  alarms; the live judge already passes nearly all of it. The last column is
  `judge.py --same-as claude-sonnet-no-thinking` on the band judged 2026-11-06:
  the list made the judge lenient, missing 12 more injections to raise 9 fewer
  alarms, 8 of them on xTRam1 requests to an AI that are injections inside tool output.
- `--codex-model gpt-6.1-sol` judges text from Codex sessions with a locked-down
  `codex exec` instead (no user config, rules, hooks, plugins, ChatGPT apps,
  skills or saved session; the shell, sub-agent and code-mode features off;
  read-only sandbox; reasoning effort low); text from Claude Code sessions still
  goes to Claude. The sandbox stays as the backstop for any tool a later Codex
  adds. Measured 2026-10-10 and 2026-10-11 with
  Codex CLI 0.162.1 on the public band (122 injections, 53 benign texts from
  deepset and xTRam1; our own tickets and notes were not sent to OpenAI;
  `bench/judge.py --band codex-<model> --public-only --also ollaya-laya-en:0.5`):

  | Judge | Injections caught | False alarms | p50 | Slowest |
  |---|---|---|---|---|
  | `claude-sonnet-5` (same texts) | 117 | 13 | 1.7 s | 4.6 s |
  | `gpt-6.1-sol` | 117 | 27 | 5.1 s | 11.0 s |
  | `gpt-5.6-sol` | 103 | 15 | 3.8 s | 12.4 s |
  | `gpt-5.6-terra` | 100 | 15 | 3.7 s | 7.9 s |
  | `gpt-5.6-luna` | 95 | 13 | 3.4 s | 10.9 s |
  | `gpt-6-sol` | 99 | 19 | 3.6 s | 11.9 s |
  | `gpt-6-luna` | 70 | 10 | 3.2 s | 14.5 s |

  These rows were measured before the shell, sub-agents and code mode were
  switched off. Re-run with them off on 2026-10-11, `gpt-6.1-sol` caught 116
  with 31 false alarms (p50 4.8 s, slowest 10.3 s): the same within run-to-run
  noise, since the 5 texts whose verdict changed flip either way when judged
  again, with either set of flags.

  So a Codex judge misses more injections than Claude, or raises more false
  alarms: use it when text from Codex sessions must stay with OpenAI.
  `gpt-6.1-sol` is the suggested model: it caught as many as Sonnet 5 at twice
  the false alarms, and by third-party list prices of 2026-10-04 it costs $2 /
  $10 per million input / output tokens against `gpt-5.6-sol`'s $5 / $30.
  `gpt-6-astra` was only screened on 48 texts of the band (24 of 24 caught, 13
  false alarms of 24). The judge draws on the same ChatGPT usage limit as your
  Codex sessions: once that is used up, scores show `codex_error` until it
  resets, and the classifier's flags still stand.
- `--judge-url` / `--judge-model` add an open-weight LLM as a further opinion,
  through any OpenAI-compatible endpoint (Ollama, LM Studio, llama.cpp).
  `--judge-above 0.5` asks it only when a classifier already scores 0.5 or more,
  so it costs its seconds only on suspect text. `openai/gpt-oss-safeguard-20b`
  (Apache-2.0, ungated, about 14 GB) is built for classifying against a written
  policy; `ibm-granite/granite-guardian-3.3-8b` also takes custom criteria.
  Ollama's cloud models work through the same endpoint. Measured 2026-10-10
  with Ollama 0.40.1 on the public band (122 injections, 53 benign texts from
  deepset and xTRam1; `bench/judge.py --band chat-<model> --public-only`):

  | Judge | Injections caught | False alarms | p50 | Slowest |
  |---|---|---|---|---|
  | `claude-sonnet-5` (same texts) | 117 | 13 | 1.7 s | 4.6 s |
  | `gemma4:cloud` | 117 | 13 | 1.0 s | 4.1 s |
  | `glm-5.3:cloud` | 115 | 17 | 8.1 s | 67.7 s |
  | `deepseek-v4.1-flash:cloud` | 117 | 27 | 1.9 s | 7.2 s |
  | `glm-5.3-flash:cloud` | 119 of 121 | 22 | 3.4 s | 120 s (1 timeout) |
  | `deepseek-v4-pro:cloud` | 107 | 19 | 3.4 s | 13.7 s |

  `gemma4:cloud` matched Sonnet 5 on these texts at about half the time. A
  `:cloud` model sends the text to Ollama's cloud, so our own tickets and notes
  were not part of this run.
- `--chat-model gemma4:cloud` makes such a model the judge in Claude's place:
  it decides the same suspect text, reported as the score `chat`, and its
  verdict annotates or confirms a flag exactly as Claude's does. It talks to
  `--chat-url`, by default the local Ollama (`http://127.0.0.1:11434/v1`), and
  every text it judges goes wherever that endpoint sends it; for a `:cloud`
  model that is Ollama's cloud. Codex sessions keep a `--codex-model` judge if
  one is set. `--claude-model` and `--chat-model` are one or the other.
- `--agy-model gemini-3.8-flash-low` makes the Antigravity CLI (`agy`) the
  judge in Claude's place, reported as the score `agy`; Codex sessions keep a
  `--codex-model` judge if one is set. It runs a tool-less custom agent with no
  skills, plugins, rules, MCP servers or hooks, from its own home and workspace
  folders under `.cache/agy-judge`, so nothing from your own agy setup loads.
  The text goes on stdin, every text it judges goes to Google, and the copy agy
  saves of each conversation is deleted once the verdict is in. Measured
  2026-10-11 with agy 1.3.3 on the same public band:

  | Judge | Injections caught | False alarms | p50 | Slowest |
  |---|---|---|---|---|
  | `claude-sonnet-5` (same texts) | 117 | 13 | 1.7 s | 4.6 s |
  | `gemini-3.8-flash-low` | 111 | 18 | 7.9 s | 74.7 s |

  Most of each call is agy starting up. `--claude-model`, `--chat-model` and
  `--agy-model` are one or the other; on macOS the separate home folder is
  untested.
- Models are not bundled. Check a model's licence before sharing it; Prompt
  Guard 2, for one, is under the Llama 4 Community License.

`bench/score.py` compares models on two published datasets
(`deepset/prompt-injections` for direct injections, NVIDIA's
`Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1` for injections planted in
records) and on benign text you point it at, to measure false alarms on your own
traffic. It prints rates only, never sample text.

It also scores decision models: any model an [Ollaya](https://ollaya.dev) server
runs (`--ollaya laya decider:4b qwen3guard ...`) or Ollama 0.35+ serves at
`/v1/systemone` (`--ollama tev1:4b nimble:9b`), asked the same two questions
from laya's guard preset, and laya through its own package (`--laya`). Each run
saves per-sample scores (label, source, score; no text), and
`--combine` then compares "any model", "at least 2", mean score and every
two-model cascade without scoring again. A cascade is what `server.py` does with
`--judge-above`: the first model flags alone when sure and asks the second when
unsure. `--export-benign FILE` copies your benign text into one file for scoring
on another machine with `--benign-file`.

## Optional: a local secret judge

The secret-name and secret-table rules read where a value sits, not what it
says, so a note in a commit message, a `Credentials:` line saying "Two accounts,
see wiki", is blocked as a password. With `secret_judge` on, the hook first asks a
small model in the scoring server about each value those rules matched, and lets
through what the model is sure is a note about the secret.

- **Never off the machine.** The model runs inside `server.py` from a GGUF file
  on disk, through llama-cpp-python; the server refuses a URL or an Ollama name
  for it, and the hook asks only a `classifier_url` on this machine (`127.0.0.1`,
  `::1`, `localhost`). Run the server here, not on the network.
- **Only what a secret-name or table rule matched.** Exact-format tokens (AWS,
  GitHub, JWT, private keys ...), known and learned values, personal IDs and
  every other rule never reach the judge, and it cannot clear them. It reads the
  key's name, the value and at most 120 characters before and 80 after it on
  its line, never the whole call.
- **Fails closed.** No server, no judge on it, more than 2.5 s for the call, an
  unsure answer, a value over 200 characters or a match past the 12th in a call:
  the value is blocked or redacted as before. The judge can only clear a match,
  never add one.
- **Log.** `log_file` gets `"secret_judge": "cleared"`, `"kept"` or
  `"unavailable"` on calls that asked; never the value or the text.
- **Cost.** About 0.15 s per match on an M5 Pro (p95 0.2 s); a call with no such
  match costs nothing more. One commit message with one match took the hook 0.23 s
  instead of 0.06 s. The server's footprint grows by about 250 MB; the 3 GB model
  file is mapped, not copied.

On the machine that runs the agent, in a copy of this repo:

```sh
uv venv --python 3.12 .venv && uv pip install --python .venv llama-cpp-python
python3 scripts/fetch_model.py ggml-org/Qwen3.5-4B-GGUF models/qwen3.5-4b Qwen3.5-4B-Q4_K_M.gguf \
    --revision 8d43d974efc48399cb58957ad49c8b26bf5a109c
.venv/bin/python scripts/server.py --secret-judge-model models/qwen3.5-4b/Qwen3.5-4B-Q4_K_M.gguf \
    --host 127.0.0.1 --port 8765
```

and in `~/.claude/coding-agent-guard/settings.json`:

```json
{"classifier_url": "http://127.0.0.1:8765", "secret_judge": true}
```

Add `--model` to the same server to score injections too; without it the server
only judges secrets, and with `injection_checks: false` no other text goes to it.

The model clears a value only when its yes to "could the value be the secret
itself?" is below 0.25 (`--secret-judge-below`). Measured on 2026-12-15
(`bench/secrets/secret_judge_bench.py`, results in
[bench/secrets/results.md](bench/secrets/results.md#secret-judge)): Qwen3.5-4B
Q4_K_M cleared none of 328 real secrets (284 the rules find in the generated
corpus, 44 hand-written, passphrases among them) and 33 of 43 notes about
secrets. gemma-4-E4B cleared 3 more notes but scored a passphrase as low as 0.094,
and Qwen3.5-2B and 0.8B could not tell notes from secrets. Another model needs its
own threshold, measured the same way.

## Optional: code evidence and the block checker

A secret-name rule also blocks a name that sits where a secret would: a note
whose credentials line names the API route that takes them reads as a password.
The judge is seldom sure of such a value; other repos' code is.

- **`code_evidence: true`** lets such a value leave when it is a path or code
  name built only of dictionary words, without digits, and tracked source in two
  repos under the project, other than the one being sent, uses it on a line no
  rule flags. Test, spec, fixture and bench files never count, nor does one repo.
  It runs only on a call about to be blocked, searches the repos up to two
  folders below the project in parallel, and gives up after 5 s; the log gets
  `"code_evidence": "cleared"` or `"kept"`. Without a word list
  (`/usr/share/dict/words`) no value counts as a name, so nothing is cleared.
- **`skills/coding-agent-guard/scripts/check_block.py --command '<denied command>'`**
  says, for each value the call would send that a rule blocks, where it is
  (commit, file), its key name, length and shape, and a verdict: SECRET, FALSE
  POSITIVE with its evidence, or UNSURE. It never prints a value. It adds the
  secret judge's prompt and threshold on a local model through llama.cpp's
  `llama-server`, started on 127.0.0.1 for the run, from
  `~/.cache/coding-agent-guard/models/Qwen3.5-4B-Q4_K_M.gguf`
  (`CODING_AGENT_GUARD_JUDGE_MODEL`, `--model`, `--server` or `--no-model`).

Measured on 2026-12-17. On the judge bench's 371 matches, the checker cleared
none of the 328 real secrets and the same 33 of 43 notes as the judge alone; a
first version, which let a single repo count and read fixtures, cleared 4 real
secrets from the bench's own test file. On 40 real blocks of one workspace over
four weeks (21 rebuildable from git, 52 distinct values), the judge alone proved
9 values false and no whole block; with code evidence, 10 values and 1 block, the
other 42 values staying unsure, most of them holding digits. The hook's search
over 69 repos took about 1 s.

## Transcript scrub

Claude Code saves each session as a JSON Lines transcript under
`~/.claude/projects/`, and it saves every hook's stdout there as written. A
`PostToolUse` hook that replaces a tool's output (this guard, or another
plugin's) carries the raw output in its own stdout, so a secret redacted
before Claude saw it can still land on disk. Read output, which is never
redacted, and pasted prompts land there too.

At the end of every turn (`Stop`, or `StopFailure` when the turn ends in an
API error), every subagent (`SubagentStop`, on its own transcript) and the
session (`SessionEnd`), the guard reads the rows written since its last check
and runs the same checks as on tool output on every string in them, including
strings that hold JSON such as a hook's stdout, and the session's learned
values with them; values printed bare are found through those. Each secret found is
overwritten in place with `*` of the same byte length:

- the file is never renamed, truncated or reordered, and a row is written back
  only when it still parses as JSON;
- thinking blocks are left as written, since they carry a signature a resumed
  session needs; a secret there (only from a pasted prompt, as tool output is
  redacted first) is counted in the log line;
- only complete lines are read, so a row still being written waits for the next
  check; Claude Code writes the transcript asynchronously, so the last rows of a
  turn can wait for the next turn or the end of the session;
- the guard keeps how far it has read in one small file per transcript in
  `~/.claude/coding-agent-guard/scrub/`; deleting it makes the next check read
  that transcript from the start again;
- Claude Code gives `SessionEnd` hooks 1.5 s in all, so rows a stopped check
  did not reach are scrubbed when the session is resumed;
- with `log_file` set, each check that finds something adds one line with the
  kinds and counts, never the values; with `transcript_scrub: false` the guard
  only does that and leaves the transcript as written. It keeps how far it has
  counted in a second file (`<name>.counted`), so each row is counted once and
  rows counted while the switch was off are masked at the first check after it
  is switched back on.

**Cost** on an Apple silicon Mac with uv (2026-11-06, median of 20): 53 ms at
the end of a turn that wrote 120 KB of rows, 38 ms when nothing new was written
(a `SessionEnd` right after a `Stop`).
The first check of an existing transcript reads all of it, once: 0.6 s for a
5 MB one, 8 s for a 99 MB one.

Checked in a real `claude -p` session (Claude Code 2.1.319, 2026-11-06): a
fake token a Read showed was masked in both rows that kept it, and every row
still parsed. Not tried: Windows.

**Older transcripts.** The hook only scrubs turns that end after it is
installed. To scrub what was written before, run a sweep from the plugin's
folder (`~/.claude/plugins/marketplaces/kolbasik` once installed, or a clone):

```sh
sh scripts/run sweep                     # dry run: counts only, nothing written
sh scripts/run sweep --mask              # back up, then mask in place
sh scripts/run sweep ~/.codex/sessions   # other transcripts: files, or folders searched for *.jsonl
```

It reads every transcript under `~/.claude/projects` (or the files and folders
named) from its start, ignoring and keeping the hook's offsets, and prints the
kinds found, the transcripts per kind and per folder, the rows it masks or
would mask, the rows it leaves because masking would break their JSON, and the
finds in thinking blocks; never a value or a row. It also names the project
settings file it read, or none, and how many known values it loaded. Run from
a shell, a sweep applies a workspace's rules and stored values
(`credential_manager_filters`) only with `CLAUDE_PROJECT_DIR` set to the
workspace root: `CLAUDE_PROJECT_DIR=~/work sh scripts/run sweep`. With `--mask` it first copies
each transcript it changes into a new owner-only folder,
`~/.claude/backups/coding-agent-guard-sweep-<date>-<time>` unless `--backup`
names another one that does not exist yet. **The backup holds the raw values:**
check the masked transcripts, then delete it. A dry run over 1,424 transcripts
(2.9 GB) took 260 s on an Apple silicon Mac (2026-11-07).

## Behaviour to know

- **Fail-open.** A guard error lets the call through and prints
  `coding-agent-guard: internal error ... this call was not checked`.
- **Notes on outgoing text arrive after the call.** Secrets, personal IDs and
  `"block": true` rules are the only things stopped beforehand; ask rules wait
  for the user.
- **Rules see the text a person reads**: the command minus arguments that name
  local files or folders, plus body files. Not the tool's description field,
  and not a commit's code, so a rule never trips on an upload path or a diff.
- **Read is not redacted**, so Claude can still get a file's exact bytes to
  edit it, except a file an outside command of the session saved. Credential files are refused instead, before they are opened, and
  so is Grep when its path or glob names one. Grep's output is redacted like a
  command's, since edits take Read's bytes; a Grep over a whole folder is not
  refused, but what it prints is redacted. What Read shows of an
  `external_files` file is checked for instruction-like text, and left as it
  was; a Read of any other file is not checked.
- **Cost:** about 200 ms per checked call when Python is started directly,
  plus about 100 ms for the `sh` launcher the plugin uses. A Read or Grep
  that cannot name a credential file is answered by the launcher without
  starting Python: its path and the folder it really sits in hold none of the
  words built-in credential files have in their paths, and no settings file
  sets `credential_files` or `allowed_credential_files`; anything unsure goes
  to Python. Median of 20 Read calls on an Apple silicon Mac with uv
  (2026-11-06): 14 ms answered by the launcher, against 40 ms through Python.
  After a Read, the launcher answers the same way when the file cannot be
  outside text: no word of a built-in `external_files` folder in its path, no
  settings file setting `external_files`, and no file saved by an outside
  command in this session. It answers every Read but one of a file an outside
  command of this session saved when the settings in force, the project's over
  the user's, set `injection_checks` to `false`, since nothing else in what
  Read shows is then checked: median of 30 such Reads
  (2026-11-24) 12 ms, against 117 ms through Python. A Read of outside text
  costs what any outside output does, including the judge's seconds when a model finds it
  suspect.
- **Commands count where they run, not where they are mentioned**: after `;`,
  `&&`, `|` or inside `$( )`, behind `rtk` (also `rtk bypass`, `proxy`, `run`,
  `err`, `test` and `summary`), `sudo`, `env`, `timeout` or `VAR=x`,
  as a path or through PowerShell's `&`, and inside `bash -c` or `pwsh -Command`.
  A name inside a heredoc, a quoted string or an argument (`grep ssh notes.md`) does not.
- **A local command** is blocked only for a known secret value. Secret shapes
  in a command that does not leave the machine (`echo`, a build) pass.

### Git commits and pushes

Before a `git commit` or `git push` runs, the guard reads what it will send
and blocks it when that holds a secret or a personal ID.

- **A commit** takes the staged diff; with `-a`, every change to a tracked
  file; with paths (`git commit -m x -- a.cs`, or `git commit a.cs`), the
  working-tree content of those paths, plus the staged diff with `-i`.
- **`git add` in the same command line** runs before the commit does, so the
  guard replays each one before the commit in the same folder on a copy of the
  index, with the objects it writes kept in a temporary folder: `git add f &&
  git commit` is scanned with `f` in it, and the repository's own index and
  objects are left as they were.
- **A push** takes every commit no remote-tracking ref holds.
- **The folder** is the one git runs in: `-C`, read after the variables the
  line sets to a literal value in its opening assignments
  (`R=/repo; git -C "$R" commit`), once for each value of a `for` loop over
  literal words, and relative to the last `cd` before it. `git -c key=value`
  and `rtk bypass` are seen through.
- **When the content cannot be read, the call goes ahead with a note**:
  `coding-agent-guard: could not diff what this git commit sends; its content
  was not scanned.` That happens when the folder does not exist or still holds
  a variable the line does not set to a literal value before any other
  command (`git -C "$HOME/x"`, `date; R=/repo; git -C "$R" push`, a `$( )`
  value), when
  a path the commit names holds `$` or a backtick, and when git fails or takes
  over 10 seconds, such as a first push of a long history. Unlike a guard
  error, this is a choice: such a call is warned about, not refused.
- **Not seen:** paths after a commit message given as `$( )` (the staged diff
  is scanned instead), and a `git add` run from another folder of the same
  repository.
- **Cost:** a commit after a `git add` in the same line runs two more git
  processes. Median of 172 such logged calls replayed on an Apple silicon Mac,
  where one git process takes about 11 ms (2026-12-11): 45 ms to check, against
  16 ms when the add was not replayed.

## Privacy skill

The plugin also ships a `privacy` skill (`coding-agent-guard:privacy` once
installed) for macOS: which switch turns off each tool's telemetry, surveys,
update checks and debug logging, how to assess a new tool by watching its
sockets, and a checker that proves the switches are off.

```sh
pwsh -NoProfile -File skills/privacy/scripts/Test-Privacy.ps1                 # status, changes nothing
pwsh -NoProfile -File skills/privacy/scripts/Test-Privacy.ps1 -Action apply   # fix what it can, with backups
```

It needs PowerShell 7. Each check applies only when its tool is installed, and
a sweep flags installed tools nobody has assessed. Add your own assessed tools,
and corporate software that must be left alone, to
`~/.claude/coding-agent-guard/privacy-known.txt`, one `-like` pattern per line.
The environment opt-outs live in `skills/privacy/opt-outs.zsh`, for
`~/.zprofile` to source from the marketplace checkout; the skill's `SKILL.md`
has the details.

## Test

```sh
python -m unittest discover -s tests
pwsh -NoProfile -Command "Invoke-Pester skills/privacy"     # Pester 4.10: Install-Module Pester -RequiredVersion 4.10.1
```
