# Security policy

RGE Guard runs on your own machine and checks an AI coding agent's tool calls before they run. It reads those calls
as text, and the way it sorts commands into reads, writes and deletes is heuristic, so a command it misreads can get
past the rules. [docs/LIMITS.md](docs/LIMITS.md) lists the gaps that are already known. Reports of new ones are welcome:
they are how the rules get better.

## Supported versions

RGE Guard is pre-release (0.1.0). Only the latest version gets fixes.

## Reporting a bypass

Report it privately, in either way:

- GitHub: at https://github.com/Krishna2805/rge-guard open the **Security** tab, then **Report a vulnerability**.
- E-mail: krishkaranth2005@gmail.com, with "RGE Guard" in the subject. Use this if you have no GitHub account or the
  button is missing.

Please do not publish a working bypass of the default rules until it has been answered.

Include, as far as you can:

- the RGE version (`rge --version`), the host (Antigravity, or Claude Code with
  its mode: enforcing or log-only) and the Windows version;
- the rule file, or "default rules";
- the exact tool call: the command text, or the tool name and its input, and the folder it ran in; for a script,
  the script itself or a small one that shows the same thing;
- what RGE decided: the matching line from `~\.rge\logs\<host>\<date>.jsonl` (`<host>` is `claude-code` or
  `antigravity`, `<date>` the local date; a full file continues in `<date>.1.jsonl`, ...). Logging is best effort,
  so a report without a log line is fine too;
- what you expected instead.

RGE redacts common secret shapes in the Claude Code log, but read everything you send (the command, the tool
input, the rule file and the log line) and remove anything private first.

A confirmed bypass of the default rules is either fixed in a later version or, when reading the command text cannot
catch it, added to docs/LIMITS.md.

## What counts

A security report:

- a tool call that the default rules (or a rule you wrote) should block or ask about, but RGE allows: for example a
  write into the agent's configuration, a rule file or an instruction file that RGE reads as something harmless;
- a hook that fails open: an input, a crash or a short command or script that takes too long to check, so that a call
  goes through that RGE should block or ask about (Antigravity, or Claude Code in enforcing mode);
- `rge uninstall`, `rge cc uninstall`, `rge logs prune` or the automatic log cleanup deleting or changing a file
  that RGE did not write;
- a secret written to the Claude Code log in one of the shapes docs/GUIDE.md says are redacted.

Not a security report (an ordinary issue is fine for these):

- RGE asks or blocks when it should not (a false alarm);
- a gap docs/LIMITS.md already lists: programs RGE does not read (compiled programs, Java, Go or C#
  source, code run by test runners), values computed at run time, bash `eval` / `source`, a link
  inside a script that points into a protected folder;
- Claude Code not blocking or asking when it was installed with `--log-only`: that mode only records. What it writes to
  the log, and the files it changes, are still in scope above;
- a call that went through because someone approved RGE's question, or because the host was run in a mode that
  approves or skips questions (`--dangerously-skip-permissions`);
- an agent or program that changes files without going through the host's tool calls.
