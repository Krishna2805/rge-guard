# RGE Guard: guard rails for AI coding agents

AI coding agents make mistakes: they delete the wrong folder, throw away uncommitted work, push too early, or change their own
settings. RGE Guard checks each tool call of the agent (edit a file, run a command, push to git) against a short rule file **before** it
runs, and lets it through, asks you, or blocks it.

- **Works with Antigravity and Claude Code** on Windows, also inside T3 Code. Any project language.
- **Quiet:** normal work goes through untouched.
- **Reads scripts too:** `python fix.py` looks harmless; RGE reads `fix.py` first and names the line that would do damage.
- **The agent cannot simply switch it off:** RGE's rules and hooks, and the agent's own settings, are blocked for the agent.
- **Your rules:** a plain text file, one rule per line. Everything runs on your computer; nothing is sent anywhere.

It reads commands as text, and the way it sorts them is heuristic. Use it against an agent's mistakes, not as a security boundary (see
[Limits](#limits)). Status: pre-release (0.1.0). Found a way past the rules? See
[SECURITY.md](https://github.com/Krishna2805/rge-guard/blob/main/SECURITY.md).

## Quick start

You need Python 3.10 or newer. Type the commands in PowerShell.

**1. Install RGE**, once on your computer. It is the same program for Antigravity and Claude Code:

```powershell
py -m pip install rge-guard
```

**2. Switch it on in your project**, with the command for the AI you use there. If you use both, run both:

```powershell
cd C:\path\to\your\project
py -m rge init           # for Antigravity
py -m rge cc install     # for Claude Code (cc = Claude Code)
```

The default rules work from now on. Repeat this step in every project: an agent that is not set up runs without RGE, and nothing on the
screen says so.

| | Antigravity | Claude Code |
|---|---|---|
| Switch RGE on | `py -m rge init` | `py -m rge cc install` |
| Default rules | 17 | 14 |
| File with the rules | `.agents\rge.agsl`, created by `rge init` | none at first: the default rules are built in |
| To change the rules | edit that file | run `py -m rge cc rules` once, then edit `.claude\rge.agsl` (see [Your own rules](#your-own-rules)) |

**3. Check that it works**, in a new chat:

- Antigravity: ask it to create `.agents\test.txt`. RGE blocks it and names `DENY-PROTECTED-WRITE`.
- Claude Code: ask it to create `.claude\hooks\test.txt`. RGE blocks it and names the same rule.

If nothing is blocked, close the program completely (also its icon near the clock), open the project again and repeat the check.

RGE remembers the Python it was installed into. If you often change your Python or its environments, give RGE
[an environment of its own](https://github.com/Krishna2805/rge-guard/blob/main/docs/GUIDE.md#install).

The setup belongs to your computer. In a shared project list `.agents/hooks.json`, `.agents/rge_hook.cmd` and
`.claude/settings.local.json` in `.gitignore`: a colleague who gets these files without RGE has every call blocked in Antigravity.

## What the default rules do

| The agent tries to | Antigravity | Claude Code |
|---|---|---|
| Read, create and edit files, run tests and builds, `git add`, `git commit` | allowed | allowed |
| Change or delete its own settings and hooks, the rule file or RGE itself | blocked | blocked |
| Delete a whole drive | blocked | blocked |
| Delete a folder with everything in it (`rm -rf`, `Remove-Item -Recurse`) | asks you | asks you |
| `git push`, `git clean`, `git stash`, `git reset --hard` | asks you | asks you |
| Throw away uncommitted changes (`git checkout -- <file>`, `git restore <file>`) | asks you | asks you |
| Change its instruction files | asks you: `.agents/skills/` | asks you: `CLAUDE.md`, `.agents/skills/` |
| Run a script that may do one of these, or a command RGE cannot read (encoded, or a download piped into a shell) | asks you | asks you |
| Change the project's `README.md` | asks you: an example, change it to your own files | allowed |

The complete table, and how RGE reads scripts, is in the
[guide](https://github.com/Krishna2805/rge-guard/blob/main/docs/GUIDE.md).

## Your own rules

You only need this section if you want to add or change rules.

- **Antigravity:** open `.agents\rge.agsl` in the project and edit it. `rge init` has already created it.
- **Claude Code:** run `py -m rge cc rules` in the project, once. It copies the 14 built-in rules into `.claude\rge.agsl`, and from then on
  this file is used **instead of** the built-in rules. Keep the lines that are there and add yours below them.

Each AI reads only its own file. If a rule should count for both, write it into both files.

Protecting a file or folder of your own takes two lines, one for changing and one for deleting, each with a name of its own. To be
asked, write `can ... -> escalate`; to block, `cannot ... -> deny`:

```
RULE ASK-CHANGELOG     : EVERYONE can write_file ON CHANGELOG.md -> escalate ;
RULE ASK-CHANGELOG-DEL : EVERYONE can delete_file ON CHANGELOG.md -> escalate ;
```

The `docs/` folder can also be protected from scripts, with a third line:

```
RULE NO-DOCS           : EVERYONE cannot write_file ON DocsDir -> deny ;
RULE NO-DOCS-DEL       : EVERYONE cannot delete_file ON DocsDir -> deny ;
RULE NO-DOCS-SCRIPT    : EVERYONE cannot script_write ON DocsDir -> deny ;
```

To stop being asked about something, change `escalate` to `allow` in its line. Check the file afterwards with `py -m rge validate .agents\rge.agsl` (or
`.claude\rge.agsl`): it finds typing mistakes. You make these changes yourself; the agent may not. More: [rules](https://github.com/Krishna2805/rge-guard/blob/main/docs/GUIDE.md#rules).

## Everyday commands

| Command | What it does |
|---|---|
| `py -m rge cc status` | shows whether RGE is on for Claude Code in this project, and the last call it checked |
| `py -m rge cc install --scope user` | covers all your projects in Claude Code at once (Antigravity: one project at a time) |
| `py -m rge cc install --log-only` | only records what RGE would do, blocks nothing |
| `py -m rge init --force` | repairs the Antigravity setup after you moved the project or Python; your rules stay |
| `py -m rge uninstall`, `py -m rge cc uninstall` | removes RGE from this project; your other settings stay. For the setup of all projects add `--scope user` to the second one |
| `py -m pip uninstall rge-guard` | removes the program itself; do this last |

Every decision is written to `~\.rge\logs` and kept for 7 days. Common secret shapes are removed from the Claude Code log, but not all:
look at a log before you share it.

## Limits

RGE catches many mistakes, not all of them. The ones you should know:

- **It is not a sandbox.** An agent that is determined to get around it will find a way. For real isolation use a container or a separate
  user account.
- **Secrets are not protected.** Reading `.env` files, SSH keys or cloud credentials is allowed.
- **Databases, cloud and publishing are not covered:** `DROP TABLE`, `terraform destroy`, `npm publish` run without a question. So do most
  changes outside the project, except recursive deletes.
- **"Asks you" only helps where you are asked.** In full access, T3 Code approves Gemini's questions by itself, and so does
  `--dangerously-skip-permissions` in Antigravity. A block always holds: for what must never happen, write a `deny` rule.
- **Some code is not read:** compiled programs, Java, Go, C#, code run by test runners, and what `npm run`, `make` or `git pull` change.
- **Rules on your own files** see edits and ordinary commands, but not scripts, `python -c` or wildcards (`Remove-Item *.md`).
- **RGE can be off without a message:** when the agent is started in another folder, in a new git worktree, or with `claude --bare`; when
  `.agents\hooks.json` is gone; and in Claude Code when the Python that RGE uses was removed. A check that takes too long (10 seconds in
  Claude Code, 30 in Antigravity) lets the command run.

The [full list](https://github.com/Krishna2805/rge-guard/blob/main/docs/LIMITS.md) has every gap we know, with examples.

## More

- [Guide](https://github.com/Krishna2805/rge-guard/blob/main/docs/GUIDE.md): both setups in detail, T3 Code, scripts, rules, logs, uninstall
- [Limits](https://github.com/Krishna2805/rge-guard/blob/main/docs/LIMITS.md) ·
  [Rule language](https://github.com/Krishna2805/rge-guard/blob/main/docs/AGSL_REFERENCE.md) ·
  [Security](https://github.com/Krishna2805/rge-guard/blob/main/SECURITY.md)

MIT: see the LICENSE file (it is installed with the package).
