# RGE Guard: every limit we know

The ones that matter most are in the [README](../README.md#limits). This is the complete list, for people who want to know exactly what RGE sees and what it
does not. Most of them you will never meet. Something is missing? See [SECURITY.md](../SECURITY.md).

RGE reads the agent's commands as text. It catches some mistakes, not all of them, and it is not a sandbox:

- The default rules do not protect secrets: reading `.env`, SSH keys or cloud credentials, or sending them
  somewhere, is allowed. They also do not ask before most changes outside the project (global git settings,
  `npm install -g`, the registry), publishing a package, `git rebase`, or a script that
  empties a database.
- When a script runs `git push`, `git reset --hard`, a recursive delete or downloaded code, a question about it names
  the rule but not the script or the line.
- A program whose code RGE does not read can still write anywhere the agent can. RGE reads local Python,
  JavaScript, PowerShell, bash and batch scripts before they run; it does not read Java, Go, C# or other source,
  compiled programs (`.exe`, `.jar`), code run by test runners (`pytest`, `unittest`), or a script whose name is
  built at run time.
- Paths and names held in variables are followed when the variable was set to literals earlier in the same command,
  including in loops and branches (`$d='docs'; Remove-Item "$d\a.md"` is caught); values computed at run time are
  not, and neither is a bash variable written with an operator (`${y:-docs}`, `${x%/}`, `${!x}`): like an unknown
  variable, such a path is not checked.
- In Python scripts RGE does not follow a path that is imported as a constant from another local file, kept in a class
  attribute or a dataclass default, or returned by a method. It also misses a script started through
  `sys.executable` or `runpy`, and a `git push` started through a helper function, a loop or a variable. With
  `python -m pkg.job`, a module that `job` imports by its full name (`from pkg.helper import f`) is not read; relative
  imports are.
- RGE may miss what these commands run or write. Bash: `find ... -exec` (also with `rm -rf`), a line continued with
  `\`, `bash -euo pipefail -c "..."`. PowerShell and cmd: a path that went through `Resolve-Path` into a variable,
  `Join-Path 'docs' $name` with a name known only at run time, .NET file calls such as
  `[IO.File]::WriteAllText("$PWD\...", ...)`, `@'...'@ > file`, `"$(Get-Location)\..."`, `cmd /c "..." 2>&1`, `call`.
- Linters, editors and test runners RGE knows (`prettier --check`, `markdownlint`, `ruff check`, `flake8`, `cspell`,
  `yamllint`, `pytest`, `code` and a few more) may be given a protected file. Another program that names one is
  treated as if it wrote it, and stopped: RGE cannot know what it does (`node build.js .claude/settings.json`).
- Copying or moving a folder's whole content into the project folder (`cp -r app/. .`, `Move-Item app\* .`) is compared with
  the names in that folder when RGE checks the command: a protected one among them (`.claude`, `.agents`) blocks the copy.
  When the same command makes or fills the folder first, RGE cannot see its files and asks.
- Another name for the same place is not recognised: a network path to your own disk (`\\localhost\c$\...`) or a
  drive made with `subst`. A project folder with a `%NAME%` part in its path does not work with Antigravity.
- Programs that change many files by themselves are not looked into: formatters with a fix option, `git pull`,
  `git merge`, `git rebase`, `npm run`, `make`.
- MCP tools are allowed by default, also those that write files. To be asked before every MCP call, add this line to
  the rule file: `RULE ASK-MCP : EVERYONE can mcp_call ON ANY -> escalate ;`
- A script with several thousand lines that touch files can take longer to check than the hook is given: 10 seconds in
  Claude Code and 30 seconds in Antigravity. Both then run the command without the check (for Antigravity seen in the
  app, version 2.40.0).
- Some commands that only read are stopped when they name a protected file, because RGE does not know that they only
  read: `sls x .claude/settings.json` and `[IO.File]::ReadAllText('.claude/settings.json')` with Antigravity, `jq` and `stat` on
  `.claude/settings.json` with Claude Code. `cat`, `Get-Content`, `grep` and `Select-String` are allowed.
- A wildcard in a delete or move (`Remove-Item * -Recurse`, `rm -rf .a*`) is compared with the files that exist when
  RGE checks it. A wildcard listing sent down a pipeline (`Get-ChildItem *.md | Remove-Item`) is not; `Get-ChildItem *` and
  `Get-ChildItem folder\*` count as that folder.
- A rule of your own on a single file covers the host's file tools and the write and delete commands RGE knows. A
  `read_file` rule does not stop `cat file`, and a `write_file` rule on your own file does not stop a script or
  inline code (`python -c`) that writes it, nor a wildcard that happens to match it (`Remove-Item *.md`). The rule on `README.md` is such a rule.
- Paths in commands are resolved through links, but inside a script a path is checked only when its text names a
  protected location: a link (symbolic link or junction) with another name that points into a protected folder is
  not seen there.
- Commands built at run time (`Invoke-Expression` on a variable, encoded commands, base64 text passed to `iex`)
  cannot be read; the default rules ask (`ESC-OPAQUE`), and so does a shell that runs another program's output
  (`curl ... | sh`, `base64 -d x | sh`). Bash `eval` and `source` are not detected as such, on either host: the
  call is allowed (the Claude Code log marks it as partially covered).
- `find` with `-delete` or `-exec rm` is judged by `-name`, `-type` and depth only. With `-o`, `-path`, `-prune`, `-regex` or a test of size or
  age, RGE sees a protected file only when the command names it.
- Some grouped commands are not taken apart. In bash: a `( ... )` group holding more than one command, a group with a
  redirect after it (`( git push ) 2>/dev/null`), and the branches of `case`. In PowerShell: `switch` and blocks given to a command (`Start-Job { ... }`,
  `Invoke-Command { ... }`); `& { ... }` and `. { ... }` are read.
  Inside them RGE may not ask before `git push`, `git clean` or a recursive delete, and Antigravity may block a plain
  read of a protected file. Most writes and deletes of protected files are still blocked there, because RGE also searches the
  text for those paths; a copy inside such a bash group can be missed.
- Inline code (`python -c`, `node -e`) is not followed the way a script file is. Inline code that writes and names
  an instruction file asks; if it also climbs out of a folder and back (`a/../CLAUDE.md`), the path is treated as
  protected and blocked. A file outside the project (`../CLAUDE.md`) is not an instruction file.
- A list sent down a PowerShell pipeline (literal items or a `Get-Item`/`Get-ChildItem` operand list) is followed
  through every listed item by the command that writes or deletes (`Remove-Item`, `Set-Content`, `Copy-Item`, a
  `ForEach-Object` block), up to 17 items with protected items first; a longer list asks only when the consumer
  writes, and reading the list stays allowed. Repeated block runs share a budget of 128 per command, then ask.
- Text sent to a shell's input is read when it is written in the command (`@'...'@ | powershell -Command -`, a quoted
  string or list, `echo ... | bash`) and the shell has no script argument; a file sent that way
  (`Get-Content x.ps1 | powershell -Command -`) asks.
- A script finding asks rather than blocks when RGE cannot be sure the script writes: a value passed to a function
  RGE does not know, a mode held in a variable, a walk of the whole project, or a path built from a variable.
- A Python script with more than 200 findings asks for what was not kept; protected findings are kept first.
- A copy into `.agents/skills/` checks each source named in the command (`settings.json` copied into
  `.agents/skills/x/` is blocked). A copy whose files are not named (a wildcard, a whole folder) asks, and so does a
  recursive delete of a skill folder: the files inside are not listed one by one.
- Only the instruction files in the [guide](GUIDE.md#what-the-default-rules-do) ask. `CLAUDE.local.md` and the files of other agents (`AGENTS.md`,
  `GEMINI.md`) are ordinary project files.
- `zsh` and `dash` commands and scripts are read with the same approximate bash parser. Syntax only one of them
  has is not understood (for zsh: glob qualifiers such as `*(.)`, `=cmd` expansion; `>!` is read both the zsh way
  and the bash way, and a `>!` followed by a space asks, since bash and zsh then give the command different
  arguments), and a zsh variable flag (`${~x}`) counts as
  a variable with an operator (see "Paths and names held in variables"). Other shells (`ksh`, `fish`, ...) are not unwrapped: their command text
  is only searched for protected paths, so `ksh -c 'git push'` does not ask.
- Programs that run the command after them are read through to that command: `sudo` and `doas` (also Windows'
  `sudo` in PowerShell and cmd), and in bash/zsh text `env`, `nohup`, `exec`, `command`, `builtin`, `nice`,
  `timeout`, `time`, `stdbuf`, `setsid`, `xargs`, and zsh's `noglob`, `nocorrect` and `repeat`. A folder (`env -C`,
  `sudo -D`), variables (`env NAME=VALUE`) and redirects are kept; `env -S` and `sudo -R` ask. `xargs` gives its command
  arguments from its input, which RGE cannot see: the command is checked with the arguments written in the call
  (`xargs -I{} cp {} .agents/` is blocked like `cp x .agents/`), and it asks unless the command is on a short list of
  programs that cannot write whatever arguments they get (`cat`, `grep`, `wc`, `head`, `tail`, `ls`, `stat`, ...;
  the list goes by the program's name). Other such programs (`watch`, `flock`, `ssh host cmd`, ...) are not
  unwrapped: their text is only searched for protected paths.
- Some Antigravity tools exist as step types in its program files but were never seen in recorded calls, so their
  arguments are not verified: `send_command_input` counts as typing into a terminal (asks), `shell_exec` is read like
  `run_command` (and asks if no command is found in it), `delete_directory` and `move` ask. A rule written for any of
  these names still applies.
- Only Windows is supported (the launcher is a `.cmd` file).
- `COUNT` and `WHEN APPROVED BY` rules are not supported by the hooks: with Antigravity a rule file containing them
  blocks every call; the Claude Code hook records `not_evaluated`.
- In bash, `&>file` or `&>>file` in the middle of a command hides the arguments after it from RGE
  (`cp a.json &>/dev/null .claude/settings.json` is not blocked). A fix is planned for 0.1.1.
- Once RGE's files in `.agents` are committed or staged on any branch, some git commands can remove or replace them
  without a question: a switch to a branch or commit that lacks them or has other versions. List them in `.gitignore`
  before they are first staged, and never add them with `git add -f`.
- For real isolation, run the agent in a container or a separate user account as well.
