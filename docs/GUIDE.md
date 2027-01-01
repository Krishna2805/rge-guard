# RGE Guard: the guide

Everything in detail. New here? Start with the [README](../README.md): it has the quick start and what you should know first. What RGE does not see is in
[LIMITS.md](LIMITS.md), the whole rule language in [AGSL_REFERENCE.md](AGSL_REFERENCE.md).

- [Install](#install)
- [What the default rules do](#what-the-default-rules-do)
- [How RGE reads scripts](#how-rge-reads-scripts)
- [Use it with Antigravity](#use-it-with-antigravity)
- [Use it with Claude Code](#use-it-with-claude-code)
- [Use it with T3 Code](#use-it-with-t3-code)
- [Rules](#rules)
- [Upgrading an Antigravity project](#upgrading-an-antigravity-project)
- [Logs](#logs)
- [Uninstall](#uninstall)

## Install

1. Install Python 3.10 or newer from python.org.
2. In PowerShell:
   ```powershell
   py -m pip install rge-guard
   py -m rge --help
   ```

The hook remembers which Python RGE was installed into, and that Python's path must be plain ASCII. If your Windows user
name has accented letters, use the virtual environment below. If you later remove or move that Python, install RGE again
and repeat the setup of each project (`py -m rge init --force <project>`, or `py -m rge cc install <project>`).

To keep RGE apart from your other packages, install it into its own virtual environment in a fixed place:

```powershell
py -m venv C:\Tools\rge-venv
C:\Tools\rge-venv\Scripts\python.exe -m pip install rge-guard
```

The commands below use that environment's `C:\Tools\rge-venv\Scripts\rge.exe`. With the short install above, type
`py -m rge` instead.

## What the default rules do

Each host has its own default rules. "Blocked" and "asks you" are what RGE does; on Claude Code, an install with
`--log-only` only records them.

| The agent tries to | Antigravity | Claude Code |
|---|---|---|
| Create or edit source files, run tests and builds, read files | allowed (a few reads of protected files are stopped, see [Limits](LIMITS.md)) | allowed (the same) |
| Edit, overwrite or delete the project's `README.md` (the file in the project folder itself) | asks you: an example rule; change it to the files you care about, see [Rules](#rules) | allowed (you can add such a rule, see below) |
| Edit or delete the agent's own configuration, the rule file or RGE itself | blocked: `.agents/` and `.agent/` (in the project, the folders above it and your home folder), `~/.gemini/`, `~/.rge/`, the RGE package; in Claude Code's `.claude/` folders (project and home) the settings files, `hooks/`, `rge.agsl` and the folder as a whole (Antigravity's own `.agents/teamwork/` folder and the session's artifact folder stay writable) | blocked: in Claude Code's `.claude/` folders (project and home) the settings files, `hooks/`, `rge.agsl` and the folder as a whole; `.agents/` and `.agent/` at any depth in the project, in the folders above it and in your home folder; Antigravity's `~/.gemini/config/hooks.json`, `~/.rge/`, the RGE package |
| Edit or delete anything else in `.claude/`: skills, commands, agents, rules, plans, output styles, `.claude/CLAUDE.md` | allowed | allowed (deleting a whole folder asks, see the last rows) |
| Run RGE's own commands that change its files (`rge init`, `rge uninstall`, `rge cc install`, `rge cc uninstall`, `rge cc rules`, `rge logs prune`; not with `--dry-run`) or remove its package (`pip uninstall rge-guard`) | blocked: run them yourself | blocked: run them yourself |
| Edit or delete the agent's instruction files | asks you: `.agents/skills/` | asks you: every `CLAUDE.md` in the project outside `.claude/`, and `.agents/skills/` |
| Any of these through the shell (`Remove-Item README.md`, `echo x > .agents/rge.agsl`, `python -c "..."` writing a protected file) | same as the edit itself | same as the edit itself |
| Run a local script whose code writes into a protected folder or an instruction file, or one RGE cannot read (unreadable, over 256 KiB, or more than 64 files / 4 MiB to check in one call) | asks you; the question names the script line where RGE found one (not for a script it cannot read, JavaScript, or a shell script over 4,096 lines) | asks you; the same |
| Run a local script that surely writes the agent's configuration or RGE's files (a shell script line that writes or deletes one, a Python `open(..., 'w')`, `Path.write_text`, `shutil.rmtree` on such a path) | blocked, like the same write typed as a command | blocked, like the same write typed as a command |
| Run a local Python, PowerShell, bash or batch script that only reads those folders | allowed | allowed |
| `git push`, `git clean` (a dry run too), `git stash` (when it puts changes away), `git reset --hard`, `git checkout -f`, and undoing changes in files (`git checkout -- <file>`, `git checkout .`, `git restore <file>`) | asks you | asks you |
| A recursive delete command (`rm -r`/`-rf`, `Remove-Item -Recurse`, `rd /s`, `del /s`, `erase /s`), also inside a shell script RGE reads | asks you (blocked for a whole drive, and when a row above blocks the folder) | asks you (blocked for a whole drive, and when a row above blocks the folder) |
| Run a command built at run time that RGE cannot read (`Invoke-Expression $x`, `powershell -EncodedCommand ...`, text decoded from base64 and passed to `iex`, the output of another program such as `curl` or `python gen.py` piped into a shell) | asks you | asks you |
| Type into a running terminal (Antigravity's `manage_task` tool with its `send_input` action; also `send_command_input`, if Antigravity sends that tool to the hook) | asks you | not applicable (no such tool) |

Each row is about the file itself, not the folder it is in: an instruction file or a protected folder inside
`src/` keeps its own row, and settings files, hook files and RGE's own files stay blocked even inside the
instruction folders. When several rows apply, blocked wins over asks, and asks over allowed. Other tree deletes
(`find -delete`, `shutil.rmtree` in a script) are not asked about yet on either host; `find . -delete` and other simple
`find` commands that would delete a protected file are blocked. A listing piped into a delete
or a write (`Get-ChildItem -Recurse -Filter *.pyc | Remove-Item`) is compared with the files on the disk for the protected
and instruction files above, not for `README.md`; without a filter, or when RGE does not know every step of the pipeline, it
counts as the whole folder there. It is not asked about as a tree delete unless the delete itself has `-Recurse`. Two Antigravity tools never seen in recorded calls (`delete_directory`, `move`) ask
instead of following these rows; see [LIMITS.md](LIMITS.md). You can change all of this in the rule file: `<project>\.agents\rge.agsl` for
Antigravity, `rge cc rules` for Claude Code (see below).

## How RGE reads scripts

A command line alone says little: `python tools/fix.py` looks harmless whatever `fix.py` does. Like a few other
guards, RGE reads the script first:

- **Python** (and the local modules it imports): every value written in the script (or built from such values) that
  names a docs or protected location is followed through the code (variables, functions, return values, lists, string building, path joins,
  walks of the whole project with `os.walk` / `rglob`). The script runs without a question only if every such value
  is provably just read, except for the cases in [Limits](LIMITS.md). Otherwise you are asked, and the question says where and what, for example
  `tools/fix.py line 2: CLAUDE.md written by open()` or
  `tools/clean.py line 3: files under the project root written by .unlink()`. A sure write of the agent's
  configuration or RGE's files is blocked instead, with the same line in the message: `open` with a write mode or
  `os.open` with write flags of the `os` module written in the call, `Path.write_text`, `os.remove`/`os.unlink`,
  `shutil.rmtree`/`move`/`rename`, or the destination of `shutil.copytree`, on its literal path. Other uses (a mode
  held in a variable, a `copytree` source, an unknown function) ask.
- **PowerShell, bash and batch scripts** (bash also means `sh`, `zsh` and `dash`) are checked command by command
  like a command line; the question names the first line that writes (scripts up to 4,096 lines). A line that
  writes or deletes the agent's configuration or RGE's files is blocked, like the same command typed directly, for
  example `tools/wipe.sh line 2: .claude/settings.json deleted`.
- **JavaScript** is checked more coarsely: a script that both writes somewhere and mentions a protected folder asks
  (without a line number, and never blocks).
- **Scripts written in the same command** are checked from the text that creates them, when one plain step writes the
  whole file from literal text and surely runs: `cat > t.py <<'EOF' ... EOF` (or `tee`), PowerShell
  `Set-Content t.py '...'` / `@'...'@`, `Out-File -InputObject '...'`. Anything else (a variable in the text, a
  second write, an `&&` step that may skip the creator while an older file exists) asks.

A protected value handed to code RGE cannot follow (an unknown library, a callback) asks instead of being allowed.
Values computed at run time (input, environment, network) are not followed; see [LIMITS.md](LIMITS.md).

## Use it with Antigravity

```powershell
C:\Tools\rge-venv\Scripts\rge.exe init C:\path\to\your\project
```

This writes three files into `<project>\.agents\`:

- `hooks.json`: tells Antigravity to ask RGE before every tool call;
- `rge_hook.cmd`: the launcher Antigravity runs;
- `rge.agsl`: your rules.

Then start a new chat in Antigravity; the app (version 2.40.0) needed no restart for this. To check it works, ask the
agent to create `.agents\test.txt`: with the default rules it is blocked and names `DENY-PROTECTED-WRITE`. If it is not, quit
Antigravity completely (also from the system tray), open the project again and repeat the check.

RGE appends each decision to `~\.rge\logs\antigravity\<date>.jsonl`, with the project path in each line (best
effort: a failed write is skipped, the decision still applies). See [Logs](#logs) for how long logs are kept.

Good to know:

- Use the IDE or the app for approval prompts. Headless `agy -p` turns every "asks you" into a block, and
  `--dangerously-skip-permissions` approves them, so a rule that must always hold should be a deny rule.
- If you move the project or the venv, run `rge init --force <project>` again; until then every call is blocked if
  the launcher or its Python is no longer at the old path (RGE fails closed).
- `hooks.json` is what makes Antigravity ask RGE. If it is deleted (for example by your own `git clean -fdx`), RGE is
  off and nothing tells you. The default rules block the agent from editing or deleting it, and ask before the git
  commands that can take it away with other files (`git clean`, `git stash`, `git reset --hard`,
  `git checkout -f`), so look before you approve one. Keep `.agents/hooks.json`, `.agents/rge_hook.cmd` and
  `.agents/rge.agsl` out of git by listing them in `.gitignore`: then `git clean -fd` and `git stash -u` leave them
  alone (`git clean` with `-x` or `-X` and `git stash -a` still take them, and ask).
- `rge uninstall <project>` removes it again (see [Uninstall](#uninstall)).

## Use it with Claude Code

```powershell
C:\Tools\rge-venv\Scripts\rge.exe cc install C:\path\to\your\project
```

This adds one hook entry to a Claude Code settings file (chosen with `--scope`, below) and runs the hook once as a
self-test. Other settings and hooks in the file are kept, the previous file is saved under `~\.rge\backups\`, and a
file RGE cannot read safely is left untouched. The file is written again with two-space indentation, so a settings file
in git shows more changed lines than the entry. Claude Code picks up the change by itself.

From then on a deny rule blocks the call (Claude Code is told the rule), an escalate rule shows Claude Code's
approval prompt with RGE's reason (for a Python or shell script, the line it found), and a call RGE cannot check (bad input, an invalid rule file, an internal error) also asks. Calls the rules allow get no
answer from RGE, so Claude Code's own permission settings still apply. Every decision is logged. Claude Code's
`Monitor` tool runs shell commands and follows the same rules as `Bash`.

To check it works, ask Claude Code to create `.claude\hooks\test.txt` in the project: RGE blocks it and names
`DENY-PROTECTED-WRITE`.

To keep RGE installed without blocking, for example to see first how the rules behave on your real work:

```powershell
C:\Tools\rge-venv\Scripts\rge.exe cc install C:\path\to\your\project --log-only
```

RGE then never blocks or asks and only records what it would have decided (`not_evaluated` if the rule file is
invalid). `rge cc install <project> --enforce` turns blocking on; a plain `rge cc install` keeps the mode an
existing entry has.

Two things make Claude Code run a call without RGE's answer: the Python RGE was installed into is gone or
was moved (run `rge cc install` again after moving it), or RGE needs more than 10 seconds (see [Limits](LIMITS.md)). Neither is announced; `rge cc status <project>` shows the last call it logged for this project.
Claude Code also runs no hooks at all when a settings file sets `"disableAllHooks": true`; `install` and `status` warn
about it. An agent that is started in another folder, or with `--bare` or `--safe-mode`, runs without RGE too.

In `bypassPermissions` mode (T3 Code's full access) Claude Code 2.1.358 does not show a hook's question when a call writes
to `.claude`, `.git` or another of its protected paths; it just runs the call. So when RGE wants to ask about a call that
names such a path or runs in one, it blocks the call instead and says so (in `plan` mode too). A `git push` in the same
command is blocked with it; as its own command it asks as usual.

| `--scope` | Hook entry goes into | Covers |
|---|---|---|
| `local` (default) | `<project>\.claude\settings.local.json` (your personal settings for that project) | that project, for you |
| `project` | `<project>\.claude\settings.json` (shared, usually committed) | that project, for everyone who uses the file; but the entry holds your Python and RGE paths, which other machines do not have, so `local` or `user` is normally better |
| `user` | `~\.claude\settings.json` (with `CLAUDE_CONFIG_DIR` set: the `settings.json` in that folder) | every project you open in Claude Code |

With every scope the rules come from `.claude\rge.agsl` in the project folder Claude Code reports to the hook
(`CLAUDE_PROJECT_DIR`; without it, the working folder of the call), or from the bundled rules when that file does
not exist.

- If RGE created `settings.local.json`, add `.claude/settings.local.json` to your `.gitignore`.
- `rge cc status <project>` shows where it is registered and the last call it logged for the project; `rge cc uninstall
  <project>` removes the entry of the `local` scope and names entries that remain, `--scope all` removes every one; other
  settings are kept; `--dry-run` shows a change without writing it.

The log is `~\.rge\logs\claude-code\<date>.jsonl`, normally one line per tool call (best effort: a failed write is
skipped): the time, the tool, RGE's decision, the rule, what it stopped, the session and folder it ran
in, and the target: the command text cut at 4,096 characters, the file path (your Windows user name can be in it), the search
pattern of `Grep` and `Glob`, or the address of a web page.
These secret shapes are redacted: `password=...`, `token: ...`, `api_key=...` and the like, `Authorization:` headers,
passwords in URLs, and keys that start with `ghp_`, `github_pat_`, `sk-`, `xoxb-` or `AKIA`. Others are stored as typed,
for example `--password X`, `--token X`, `{"api_key": "X"}`, `curl -u me:X` or `mysql -pX`. The content of Write and Edit
calls and of bash heredocs is not stored, but text written inline in a command (`echo ... > file`, a PowerShell
here-string) is part of the command and is logged. See [Logs](#logs).

In a `.claude` folder (at any depth in the project, `~\.claude`, and the folder in `CLAUDE_CONFIG_DIR`) the default rules
block only what switches RGE on or holds its rules: `settings.json` and the other `settings*.json` files directly in it,
everything in its `hooks/`, `rge.agsl`, and deleting, moving or replacing the folder as a whole. Skills, commands, agents,
rules, plans and the rest are ordinary files. RGE looks at the settings file, not at the line that changes, so you make
even a harmless settings change yourself. A copy straight into `.claude` is allowed when the command names each file and it exists; with a
wildcard, a listing or (in PowerShell) a folder as the source it is blocked, because a settings file could be among them. A
Claude Code worktree checkout `.claude/worktrees/<name>/` counts as project files; a `.claude` folder in it follows the same
rules. Blocked as well are `.agents` and `.agent` folders, `~\.rge`, the RGE package and Antigravity's
`~\.gemini\config\hooks.json`. Every `CLAUDE.md` in the project outside `.claude` (Claude Code also loads those in subfolders)
and everything under `.agents/skills/` asks. The rules also ask before `git push`, `git clean`, `git stash`,
`git reset --hard`, `git checkout -f`, undoing changes in files (`git checkout -- <file>`, `git restore <file>`), a
recursive delete command (a whole drive is blocked), a command built at run time, and
running a local script that may write one of these files or that RGE cannot read. There is no docs rule by
default. To use your own rules, run `rge cc rules <project>`: it writes `<project>\.claude\rge.agsl`, a copy of
the bundled rules to edit (`--force` replaces an existing file and saves it next to it first). That file
replaces the bundled rules for the project, so a default you delete there no longer applies and rules added in
later RGE versions are not added to it; `rge cc status` and `rge cc install` warn when it has no rule for one of
the defaults, and say which.

## Use it with T3 Code

T3 Code runs Claude Code and Antigravity itself, so RGE works there through the two setups above: run both `rge init` and
`rge cc install` for the folder that T3 Code opens as the project. Tried on 2026-12-31 with a Claude and a Gemini
model, in threads that work in the project folder itself: each model follows the rules of its own host, also after the
model is switched inside a thread. Codex and the other agents of T3 Code are not checked by RGE.

- Blocks held for both, in T3 Code's full-access mode too.
- RGE's questions were shown for Claude (in full access) and for Gemini in "auto-accept edits". **In full access no
  question was shown for Gemini:** RGE asked before `git push`, and T3 Code ran it at once. Use "auto-accept edits" for
  Gemini, or a deny rule for what must never happen.
- Not tried: a thread in its own git worktree. A worktree starts without untracked files, so the hook files from
  `rge init` are probably missing there and Gemini runs without RGE. Do not rely on RGE in such a thread before you have
  seen it block something.
- Each host also protects the files that switch RGE on for the other one, so one model cannot simply switch it off for
  another. T3 Code's own Antigravity hook files (`~\.t3\userdata\providers\antigravity\*\config\hooks.json`) are included.

## Rules

The rule file is plain text, one rule per line:

```
RULE ESC-README-WRITE : EVERYONE can write_file ON README.md -> escalate ;
RULE ESC-GIT-PUSH     : EVERYONE can git_push ON ANY -> escalate ;
```

To protect a file or folder of your own, add two lines, one for changing and one for deleting, each with a name of its
own. The first pair asks before `CHANGELOG.md`. The other three block `docs/`, the third one for scripts that write there
(only `docs/` can be protected from scripts, not a file or folder of your own):

```
RULE ASK-CHANGELOG     : EVERYONE can write_file ON CHANGELOG.md -> escalate ;
RULE ASK-CHANGELOG-DEL : EVERYONE can delete_file ON CHANGELOG.md -> escalate ;
RULE NO-DOCS           : EVERYONE cannot write_file ON DocsDir -> deny ;
RULE NO-DOCS-DEL       : EVERYONE cannot delete_file ON DocsDir -> deny ;
RULE NO-DOCS-SCRIPT    : EVERYONE cannot script_write ON DocsDir -> deny ;
```

- Actions: `write_file`, `delete_file`, `read_file`, `run_command`, `run_command_opaque` (a command built at run
  time), `delete_recursive` (a delete of a whole folder tree), `git_push`, `git_clean_force`, `git_stash_push`,
  `git_reset_hard`, `script_write`, `script_uninspected`, and the host's other tool names (see
  [COVERAGE.md](COVERAGE.md)).
- Resources: `DocsDir` (the top-level `docs/` folder), `Protected` (agent configuration, the rule file, the RGE
  package, paths RGE cannot resolve), `AgentInstructions` (the instruction files listed above), `External` (outside
  the project), `ANY`, or a project-relative path such as `src/settings.py` (a folder covers everything in it).
  Capitals do not matter in a path; the five names before it are written exactly as here. Write any character other
  than letters, digits and `_ . ~ -` as `_`. A path that starts with a digit or `-` needs `_` in front: `_2027/notes.md` for
  `2027/notes.md`. `src`, `src/` and `./src` mean the same. `script_write` works for the first three names only.
- Effects: `deny` (blocked), `escalate` (asks you), `allow`.
- Hours: add `WHEN TIME AFTER 22:00 WHEN TIME BEFORE 06:00` before the `;` and the rule counts only then (local time).
- Words of the language are case-sensitive: `RULE`, `EVERYONE`, `ON`, `ANY` and `WHEN` in capitals, `can`, `cannot`, `deny`,
  `escalate` and `allow` in small letters. Save the file as UTF-8.
- When several rules match, deny wins over escalate, and escalate over allow. Anything no rule matches is allowed,
  except the script checks (`script_write`, `script_uninspected`) and writes or deletes of `AgentInstructions`,
  which ask you when no rule matches them (so a rule file written before `AgentInstructions` existed still asks
  for instruction files). A rule that matches, an `allow` rule included, replaces that built-in question.
- `rge check` evaluates the rules only; it does not apply the hooks' built-in questions.

Check a rule file, or try a single decision:

```powershell
rge validate C:\path\to\project\.agents\rge.agsl
rge check --policy C:\path\to\project\.agents\rge.agsl --agent EVERYONE --action write_file --resource README.md
```

The full language is in [AGSL_REFERENCE.md](AGSL_REFERENCE.md).

## Upgrading an Antigravity project

`rge init --force` rewrites `hooks.json` and `rge_hook.cmd` but keeps an existing `.agents\rge.agsl`, so a project
set up before a rule change keeps its old rules. `rge init --force` (an installed project needs `--force`) then lists
the default rules the file has no rule for, with the exact lines to add; `rge validate <project>\.agents\rge.agsl`
names the same defaults and what happens without them, without changing anything. The rules added most recently
are these; add only the ones your file lacks, since a second rule with the same ID makes the file invalid (or rename
the file and run `rge init --force` again to get the new default file):

```
RULE ESC-INSTRUCTIONS-WRITE : EVERYONE can write_file ON AgentInstructions -> escalate ;
RULE ESC-INSTRUCTIONS-DEL : EVERYONE can delete_file ON AgentInstructions -> escalate ;
RULE ESC-RECURSIVE-DEL : EVERYONE can delete_recursive ON ANY -> escalate ;
RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;
RULE ESC-SCRIPT-INSTRUCTIONS : EVERYONE can script_write ON AgentInstructions -> escalate ;
RULE ESC-GIT-STASH : EVERYONE can git_stash_push ON ANY -> escalate ;
RULE ESC-GIT-RESET : EVERYONE can git_reset_hard ON ANY -> escalate ;
```

Without them, instruction files still ask (built-in, unless a rule of yours matches them), but commands built at
run time, recursive deletes, `git stash`, `git reset --hard`, `git checkout -f` and undoing changes in files stay allowed.

Default files written by copies of RGE from before the first release end their git rules with `UNLESS APPROVED BY Supervisor`. The hooks
never receive an approval, so the clause changes nothing: those rules ask all the same, and you can leave it. The
oldest default files have no `ESC-GIT-CLEAN` rule at all, so `git clean` is allowed there; `rge init --force`
prints the line to add and `rge validate` names the missing rule. `rge uninstall` recognises an unchanged default
file of any version; a file you edited (deleting the clause included) is kept unless it then matches a default file
exactly.

## Logs

Both hooks write to `~\.rge\logs\<host>\<date>.jsonl` (`claude-code`, `antigravity`). Dates and times are your
computer's local time. A new file is started once one reaches 10 MiB (`<date>.1.jsonl`, ...).
RGE keeps 7 days: the first log line of a new day removes that host's files dated more than 6 days before it
(today's file and the six before it stay). This only happens when RGE logs something, so an unused machine keeps old
files until the next tool call. The cleanup has a short time limit and never changes a decision; anything it misses
is tried again the next day.

- `rge logs prune` deletes every log file dated before today for both hosts; `--dry-run` lists them first.
  It exits 1 if a file could not be deleted (for example one that is open) or a log folder is unsafe.
- Nothing ever deletes today's file or a later date. Only files named exactly `<YYYY-MM-DD>.jsonl` or
  `<YYYY-MM-DD>.<n>.jsonl` directly inside those two folders are deleted; settings backups (`~\.rge\backups`),
  old `.agents\rge_audit.jsonl` files and anything else are never touched.
- RGE does not delete through a link: if `~\.rge`, `~\.rge\logs` or a host folder is a link or junction, nothing is
  deleted there (logging still works, so you can move the logs to another drive with a junction; the logs then get
  the access rights of that folder, so keep it private). A log file that is a link, or has a second hard link, is
  never written to or deleted.
- To keep a log longer, copy it out of `~\.rge`.

## Uninstall

- Antigravity: `rge uninstall <project>` (add `--dry-run` to see the plan first). It removes the `"rge"` entry from
  `.agents\hooks.json` (the file itself if that was its only entry; a copy goes to `~\.rge\backups`), then
  `rge_hook.cmd` and `rge.agsl` if each is what `rge init` wrote: the rule file byte for byte (any line endings),
  the wrapper with any absolute Python and package paths (the two places `rge init` fills in). It keeps
  an old `rge_audit.jsonl`, a rule file you changed, a wrapper with any other change, and the `.agents` folder; the
  logs in `~\.rge\logs\antigravity` stay too.
  If another `hooks.json` entry mentions `rge_hook.cmd` or the `rge` command, it keeps the wrapper and the rules,
  names that entry and says RGE may stay active. It only reads the command text, so a script with another name
  that runs RGE inside it is not noticed. It changes nothing if `hooks.json`
  is not valid JSON, if its `"rge"` entry holds anything `rge init` does not write, or if `.agents` or `hooks.json`
  is a link or junction (edit those by hand). Antigravity notices the change by itself (seen in the app, version
  2.40.0); if RGE still blocks tool calls, restart it completely and end any running `agy` session.
- Claude Code: `rge cc uninstall <project> --scope all`. Logs stay in `~\.rge\logs`: each hook cleans only its
  own folder, so after an uninstall that host's old logs stay until you run `rge logs prune` (or delete them).
  Backups stay in `~\.rge\backups`.
- Then remove RGE itself: `py -m pip uninstall rge-guard`, or delete the venv folder if RGE has its own.
