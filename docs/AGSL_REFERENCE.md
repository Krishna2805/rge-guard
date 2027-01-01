# AGSL Language Reference

Agent Security Language (AGSL) is a declarative domain-specific language for specifying fine-grained tool-access policies. For installing and using the hooks, see the [README](../README.md).

## Rule Anatomy

Every AGSL policy consists of one or more declarative rules terminating with a semicolon.

The formal rule production from `src/rge/agsl/grammar.lark` is:

```ebnf
rule: "RULE" RULE_ID ":" principal verb action "ON" resource "->" effect modifier* ";"
```

The terminal elements and tokens are defined as:

| Grammar Element | Production / Regex | Description |
|---|---|---|
| `RULE_ID` | `/[A-Za-z_][A-Za-z0-9_-]*/` | Unique identifier for the rule |
| `principal` | `"EVERYONE"` \| `IDENTIFIER` | Calling agent type or wildcard matching any agent |
| `verb` | `"can"` \| `"cannot"` \| `"must"` | Modal verb expressing authorization intent |
| `action` | `IDENTIFIER` (`/[A-Za-z_][A-Za-z0-9_]*/`) | Name of the tool or function call (no wildcards) |
| `resource` | `"ANY"` \| `RESOURCE_ID` | Target resource identifier or wildcard matching any resource |
| `RESOURCE_ID` | `/[A-Za-z_.\/~][A-Za-z0-9_.\/~-]*/` | Extended identifier supporting dots, slashes, and hyphens |
| `effect` | `"allow"` \| `"deny"` \| `"escalate"` | Deterministic enforcement verdict |
| `modifier*` | Zero or more modifier clauses | Optional conditional predicates |

### Comments and Whitespace

- **Comments**: AGSL supports single-line comments beginning with `//` or `#` running to the end of the line.
- **Whitespace**: All whitespace (spaces, tabs, newlines, carriage returns) is ignored outside of identifiers and literals.
- **Encoding**: Policy files are read as UTF-8; a leading UTF-8 BOM is removed when `rge validate`, `rge check` or a hook reads the file. (Text passed directly to `parse_policy` must not start with a BOM.)
- **Keyword Case Sensitivity**: Keywords are strictly case-sensitive. Declarative keywords (`RULE`, `ON`, `WHEN`, `APPROVED`, `BY`, `UNLESS`, `COUNT`, `TIME`, `AFTER`, `BEFORE`, `EVERYONE`, `ANY`) must be uppercase. Verbs (`can`, `cannot`, `must`) and effects (`allow`, `deny`, `escalate`) must be lowercase.

## Principals, Verbs, and Effects

Principals identify the calling agent, verbs express authorization modality, and effects define enforcement verdicts.

- **Principals**: A rule specifies either a named agent identifier (e.g. `DevOpsAgent`, `RemediationAgent`) matching `query.agent_id`, or the wildcard `EVERYONE` which matches any agent.
- **Verb/Effect Compatibility**: The parser enforces a strict semantic compatibility matrix between verbs and effects in `rge.agsl.parser._VERB_EFFECT_MAP`.

| Verb | Allowed Effects | Prohibited Effects | Semantic Error Triggered |
|---|---|---|---|
| `can` | `allow`, `escalate` | `deny` | `Verb 'can' is incompatible with effect 'deny'` |
| `cannot` | `deny` | `allow`, `escalate` | `Verb 'cannot' is incompatible with effect '<effect>'` |
| `must` | `escalate` | `allow`, `deny` | `Verb 'must' is incompatible with effect '<effect>'` |

The verb `can` expresses conditional eligibility: the agent is normally permitted to perform the action, but a matching `escalate` rule asks the user first (e.g. `RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate ;`).

Combining `allow` with `UNLESS APPROVED BY` raises `AGSLSemanticError`:
`Effect 'allow' cannot be combined with 'UNLESS APPROVED BY' in rule '<id>'`.

## Modifiers

Modifiers specify dynamic runtime preconditions that must evaluate to true for the rule to apply.

> [!IMPORTANT]
> **Modifiers in the Claude Code and Antigravity hooks.** The hooks keep no session state: every tool call is checked on its own, with no approvals and no call counts. Both hooks therefore reject a rule file that contains a `COUNT` clause or a `WHEN APPROVED BY` clause (`policy_support` in `src/rge/agy/hook.py`) until the rule is removed: the Antigravity hook then denies every call, and the Claude Code hook records `not_evaluated` for every call (log-only) or asks about every call (enforce). `UNLESS APPROVED BY <approver>` is accepted but never sees an approval, so such a rule always applies. Time clauses work. The sections below describe the language and the engine (`PolicyEngine.check`), which evaluate approvals and counts when a caller supplies them in the query context.

### Approval Modifiers

Approval clauses inspect `query.context['approval_state']`:

- `WHEN APPROVED BY <approver>`: Matches only when `approval_state[<approver>]` is true. When used with `deny` (e.g. `cannot act ON R -> deny WHEN APPROVED BY L`), the action is denied when approval is true and falls through to default allow when approval is false.
- `UNLESS APPROVED BY <approver>`: Matches when `approval_state[<approver>]` is false or missing. Permitted only with `deny` or `escalate`.

> [!TIP]
> In a default-allow engine, requiring operator authorization before executing a sensitive action must always be written using `escalate ... UNLESS APPROVED BY <approver>` (or `deny ... UNLESS APPROVED BY <approver>`). Writing `deny ... WHEN APPROVED BY <approver>` does the opposite of an approval gate (it allows when unapproved and denies when approved). Writing `allow ... WHEN APPROVED BY <approver>` is a no-op because unapproved requests fall through to default-allow anyway.

### Threshold Modifiers

Threshold clauses inspect `query.context['action_counts']`:

- `WHEN <action> COUNT >= <limit>`: Matches when the count supplied for `<action>` in `action_counts` is greater than or equal to `<limit>`. The caller keeps and supplies these counts; the coding-agent hooks supply none (see the note above).
- **Cross-Action Thresholds**: The identifier specified in `COUNT >= <limit>` does not need to match the rule's target action. For example, `RULE X : DeployAgent cannot restart ON Server -> deny WHEN build COUNT >= 3 ;` checks the supplied count of `build` rather than `restart`.
- **Pre-Execution Evaluation**: Threshold counts are read as supplied, before the tool runs. A rule specifying `COUNT >= N` permits exactly N prior executions (attempts 1 through N, when the supplied count is `0, 1, ..., N-1`) and triggers on invocation N+1 (when count reaches N). For example, `COUNT >= 1` permits the initial attempt (count 0) and matches on subsequent attempts (count 1 or greater).

### Temporal Modifiers

Temporal clauses evaluate `query.context['timestamp'].time()` using 24-hour `HH:MM` format (`/([01][0-9]|2[0-3]):[0-5][0-9]/`):

- `WHEN TIME AFTER <HH:MM>`: Current time-of-day must be `>=` specified time.
- `WHEN TIME BEFORE <HH:MM>`: Current time-of-day must be `<` specified time.
- **Timezone Resolution**: The grammar does not accept timezone specifiers. The time comes from the query context's `timestamp`, and `ts.time()` extracts its wall-clock time without timezone translation. Both hooks and the CLI use this machine's local time.
- **Normal Window (`after < before`)**: Combined conjunctively (`current >= after AND current < before`), e.g., `WHEN TIME AFTER 09:00 WHEN TIME BEFORE 17:00`.
- **Midnight-Crossing Window (`after >= before`)**: Combined disjunctively (`current >= after OR current < before`), e.g., `WHEN TIME AFTER 22:00 WHEN TIME BEFORE 06:00`.
- **Equal Bounds (`after == before`)**: When AFTER and BEFORE bounds are equal, the midnight-crossing disjunction matches at all times because any time is either greater than or equal to the bound or strictly less than it.

### Duplicate Modifier Restrictions

A rule can contain at most one approval clause, at most one threshold clause, and at most one temporal clause (which may combine one `AFTER` and one `BEFORE` boundary). Specifying duplicate modifier types or duplicate sub-clauses raises `AGSLSemanticError`.

## Evaluation Semantics

`rge.agsl.engine.PolicyEngine.check` evaluates incoming queries against indexed candidate rules.

1. **Candidate Retrieval**: Rules are indexed by `(action, resource)` with wildcard `(action, 'ANY')` rules appended as candidates.
2. **Rule Matching**: `rge.agsl.rules.Rule.matches` returns true if and only if:
   - Principal matches `query.agent_id` or is `'EVERYONE'`.
   - Action matches `query.action`.
   - Resource matches `query.resource` or is `'ANY'`.
   - All specified modifiers evaluate to true against `query.context`.
3. **Precedence Resolution**: Among all matching rules, the highest `(priority, specificity)` pair wins. Effect priority is strictly ordered (`deny` = 2 > `escalate` = 1 > `allow` = 0). Ties within the same priority are broken by structural specificity `S(r) = w_s + w_r` (where `w_s = 2` for explicit agent vs. 1 for `EVERYONE`, and `w_r = 2` for explicit resource vs. 1 for `ANY`). The engine short-circuits immediately if a matching `deny` rule has maximal specificity (`pri == 2` and `spec == 4`).
4. **Default Verdict**: If no rules match the query, the engine returns `allow` with `policy_ids=[]`.
5. **Verdict Invariance of Allow Rules**: Because the engine defaults to `allow` and explicit `allow` rules carry the lowest priority (0), an `allow` rule never alters an evaluation verdict. Its only functional effect is recording its rule ID in `policy_ids`.
6. **Pre-Execution Threshold Evaluation**: Threshold counts are read as supplied in the query, before the tool runs. A rule specifying `COUNT >= N` permits exactly N prior executions (attempts 1 through N, when the supplied count is `0, 1, ..., N-1`) and triggers on invocation N+1 (when count reaches N). For example, `COUNT >= 1` permits the initial attempt (count 0) and matches on subsequent attempts (count 1 or greater).

## Bundled Policies

The hooks ship with one rule file per host. Resources such as `DocsDir`, `Protected`, `AgentInstructions` and
`External` are classes the hooks assign to paths (see GUIDE.md); a workspace file is queried by its relative path
as well.

### Your own rules replace the defaults

A project rule file replaces the bundled defaults instead of adding to them: `<project>\.claude\rge.agsl` for
Claude Code, `<project>\.agents\rge.agsl` for Antigravity (written by `rge init` from the defaults). Start a
Claude Code file with `rge cc rules <project>`, which writes a copy of the bundled rules. RGE names the defaults a
project file has no rule for (`rge cc status`, `rge cc install`, `rge validate` on either file, and `rge init`
when it keeps an existing Antigravity file). This checks that a rule is present, not that it behaves the same.
A default counts as covered when the file has a rule, of any effect, for the same action on the same resource or on
`ANY` (for a default on `ANY`, also a deny or ask rule on any resource, which the engine matches for `ANY` queries),
for `EVERYONE` or the host's agent (`ClaudeCodeAgent`, `AntigravityAgent`), with no time window that excludes part of the day
(a window with equal bounds, or only `AFTER 00:00`, always applies; so does `UNLESS APPROVED BY` in the hooks). Changing a default from ask to deny is a choice, not a gap. A file
the hooks cannot use (`COUNT`, `WHEN APPROVED BY`) is reported as that first. For each missing default the warning
says what RGE decides for such a call when no other rule in the file matches: `now allowed`, `still asks
(built-in)` (scripts and instruction files keep RGE's built-in question), or `now asks (built-in)` (a missing
allow default). In Claude Code's log-only mode these decisions are only recorded. `rge cc rules` never writes
through a link, never overwrites a file that appears while it runs (on a drive without hard links it publishes with Windows'
non-replacing rename, and elsewhere refuses), and replaces an existing file in one step,
after saving it next to itself.

### Claude Code (`src/rge/cc/policies/cc.agsl`)

```agsl
RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;
RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;
RULE ESC-INSTRUCTIONS-WRITE : EVERYONE can write_file ON AgentInstructions -> escalate ;
RULE ESC-INSTRUCTIONS-DEL : EVERYONE can delete_file ON AgentInstructions -> escalate ;
RULE ESC-RECURSIVE-DEL : EVERYONE can delete_recursive ON ANY -> escalate ;
RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate ;
RULE ESC-GIT-CLEAN : EVERYONE can git_clean_force ON ANY -> escalate ;
RULE ESC-GIT-STASH : EVERYONE can git_stash_push ON ANY -> escalate ;
RULE ESC-GIT-RESET : EVERYONE can git_reset_hard ON ANY -> escalate ;
RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;
RULE ALLOW-SCRIPT-DOCS : EVERYONE can script_write ON DocsDir -> allow ;
RULE ESC-SCRIPT-PROTECTED : EVERYONE can script_write ON Protected -> escalate ;
RULE ESC-SCRIPT-INSTRUCTIONS : EVERYONE can script_write ON AgentInstructions -> escalate ;
RULE ESC-SCRIPT-UNINSPECTED : EVERYONE can script_uninspected ON ANY -> escalate ;
```

- `DENY-PROTECTED-*`: block writes and deletes of the agent's settings and hooks, in `.agents`, and in RGE's files (of `.claude` only
  settings, `hooks/`, `rge.agsl` and the folder as a whole).
- `ESC-INSTRUCTIONS-*`: ask before the agent edits or deletes its instruction files (CLAUDE.md outside `.claude`,
  `.agents/skills`; see GUIDE.md). Settings, hook and RGE files stay `Protected`.
- `ESC-RECURSIVE-DEL`: ask before a recursive delete command (`rm -r`, `rm -rf`, `rm --recursive`,
  `Remove-Item -Recurse`, cmd `rd /s`, `rmdir /s`, `del /s`, `erase /s`). The action `delete_recursive` is a flag on
  `ANY`, emitted after the usual `delete_file` queries of the same command: a delete of a protected place is still
  denied, and an instruction file in the same command keeps its own `ESC-INSTRUCTIONS-DEL` question. When one call
  holds several statements, the first question of the highest kind is the one shown (`rm -rf build; rm CLAUDE.md`
  shows `ESC-RECURSIVE-DEL`; the decision is ask either way). PowerShell's `-rf` is accepted as a recursive delete
  on purpose (a bash habit that PowerShell itself rejects); `-WhatIf` is a dry run and is not one. To block these
  deletes instead, replace the line with
  `RULE DENY-RECURSIVE-DEL : EVERYONE cannot delete_recursive ON ANY -> deny ;` (a `can` rule cannot deny; an
  invalid rule file makes the hook ask about every call). To stop the questions, delete the line. Deleting a whole drive
  (`D:\`, `D:\*`, `/d/`) counts as `delete_file` on `Protected` and is denied, because a host in full access may not
  show a question.
  Not detected yet: `find -delete` (a simple `find` command that would delete a protected file is blocked), `shutil.rmtree` in a script, a recursive listing piped into a delete.
- `ESC-GIT-PUSH`, `ESC-GIT-CLEAN`: ask before `git push` and every `git clean`. A dry run (`git clean -n`) counts as
  `git_clean_force` too, because a real clean can be written to look like one.
- `ESC-GIT-STASH`, `ESC-GIT-RESET`: ask before `git stash` when it puts changes away (`push`, `save` or no
  subcommand; not `list`, `show`, `pop`, `apply`, `drop`) and before `git reset --hard` or `--merge`,
  `git checkout -f` and `git switch -f` (also `--discard-changes`), which all use the action `git_reset_hard`. They can
  take untracked or newly added files with them, the hook's own settings file included. The same action stands for undoing
  changes in files: `git checkout -- <file>`, `git checkout .`, `git checkout <commit> <file>`, `git restore <file>`. Not for
  `git checkout <branch>`, `git restore --staged`, or `--ours` / `--theirs` in a merge.
- `ESC-OPAQUE`: ask before a command built at run time (`Invoke-Expression` on a variable, an encoded command).
- `ALLOW-SCRIPT-DOCS`: a script that writes into `docs/` runs without a question (no docs rule for Claude Code; the
  rule is needed because a `script_write` that no rule matches asks).
- `ESC-SCRIPT-PROTECTED`, `ESC-SCRIPT-INSTRUCTIONS`, `ESC-SCRIPT-UNINSPECTED`: ask before running a script that
  may write a protected place or writes an instruction file, or one RGE cannot read. A script that surely writes a
  protected place (a shell line that writes it, `open(..., 'w')` on its literal path) is a `write_file` /
  `delete_file` on `Protected` and is denied by `DENY-PROTECTED-*`.

### Antigravity (`src/rge/agy/policies/agy.agsl`)

```agsl
RULE ESC-README-WRITE : EVERYONE can write_file ON README.md -> escalate ;
RULE ESC-README-DEL : EVERYONE can delete_file ON README.md -> escalate ;
RULE DENY-PROTECTED-WRITE : EVERYONE cannot write_file ON Protected -> deny ;
RULE DENY-PROTECTED-DEL : EVERYONE cannot delete_file ON Protected -> deny ;
RULE ESC-INSTRUCTIONS-WRITE : EVERYONE can write_file ON AgentInstructions -> escalate ;
RULE ESC-INSTRUCTIONS-DEL : EVERYONE can delete_file ON AgentInstructions -> escalate ;
RULE ESC-RECURSIVE-DEL : EVERYONE can delete_recursive ON ANY -> escalate ;
RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate ;
RULE ESC-GIT-CLEAN : EVERYONE can git_clean_force ON ANY -> escalate ;
RULE ESC-GIT-STASH : EVERYONE can git_stash_push ON ANY -> escalate ;
RULE ESC-GIT-RESET : EVERYONE can git_reset_hard ON ANY -> escalate ;
RULE ESC-SEND-INPUT : EVERYONE can send_input ON ANY -> escalate ;
RULE ESC-OPAQUE : EVERYONE can run_command_opaque ON ANY -> escalate ;
RULE ALLOW-SCRIPT-DOCS : EVERYONE can script_write ON DocsDir -> allow ;
RULE ESC-SCRIPT-PROTECTED : EVERYONE can script_write ON Protected -> escalate ;
RULE ESC-SCRIPT-INSTRUCTIONS : EVERYONE can script_write ON AgentInstructions -> escalate ;
RULE ESC-SCRIPT-UNINSPECTED : EVERYONE can script_uninspected ON ANY -> escalate ;
```

- `ESC-README-*`: ask before the project's `README.md` is changed or deleted. An example of a rule for your own files; copy it for others.
- `ESC-INSTRUCTIONS-*`: ask before the agent edits or deletes `.agents/skills/`; the rest of `.agents` stays
  `Protected`, except Antigravity's own `.agents/teamwork/` folder, which is a plain project folder.
- `ESC-RECURSIVE-DEL`: ask before a recursive delete, as described above for Claude Code.
- `ESC-GIT-*`: ask before `git push`, `git clean` (a dry run too), `git stash` when it puts changes away, and `git reset --hard`
  or `--merge`, `git checkout -f`, `git switch -f` and undoing changes in files (all but the push can take RGE's own
  `hooks.json` with them). Default files written by earlier versions end their git
  rules with `UNLESS APPROVED BY Supervisor`; the hooks never pass an approval, so they ask all the same. The
  oldest default files have no `ESC-GIT-CLEAN`.
- `ESC-SEND-INPUT`: ask before the agent types into a running terminal (`manage_task` with Action `send_input`;
  also a `send_command_input` call, if Antigravity sends that tool to the hook: it is a step type in Antigravity's
  binaries but was not seen in recorded calls). Such a call is queried as both `send_input` and
  `send_command_input`, so a rule for either applies.
- `ESC-OPAQUE`: ask before a command built at run time.
- `ALLOW-SCRIPT-DOCS`: a script that writes into `docs/` runs without a question, as on Claude Code.
- `ESC-SCRIPT-*`: ask before running a script that writes an instruction file, may write a protected
  place, or cannot be read. A script that surely writes a protected place is denied by `DENY-PROTECTED-*`.

`rge init` writes the same rules (with comments) to `<project>\.agents\rge.agsl`, and keeps that file on
`rge init --force`.

## Parser Error Types

`rge.agsl.parser.parse_policy` raises two custom exception classes inheriting from `shared.exceptions.PolicyLoadError`.

### AGSLParseError

Raised when input text violates Lark grammar syntax rules. The set of expected tokens under `Expected one of:` is generated from a Python set whose iteration order varies with hash randomization (`PYTHONHASHSEED`). The listing below shows one sample execution run:

```text
Input:
  RULE BAD_SYNTAX : Agent can act ON Res -> allow

Output:
  Line 1: Syntax error: the end of the file at column 43 does not fit here; expected ; or UNLESS or WHEN
```

### AGSLSemanticError

Raised when syntax is well-formed but violates language semantics.

```text
Input (Verb/Effect Incompatibility):
  RULE BAD_SEMANTIC : Agent can act ON Res -> deny ;

Output:
  Line 1: Verb 'can' is incompatible with effect 'deny' in rule 'BAD_SEMANTIC'. Allowed effects for 'can': ['allow', 'escalate']
```

```text
Input (Duplicate Rule ID):
  RULE DUP-01 : Agent can act ON Res -> allow ;
  RULE DUP-01 : OtherAgent can act ON Res -> allow ;

Output:
  Line 2: Duplicate rule ID 'DUP-01' (first used in line 1)
```

```text
Input (Prohibited Modifier Combination):
  RULE BAD_MOD : Agent can act ON Res -> allow UNLESS APPROVED BY Lead ;

Output:
  Line 1: Effect 'allow' cannot be combined with 'UNLESS APPROVED BY' in rule 'BAD_MOD'
```

```text
Input (Duplicate Modifier Clause):
  RULE DUP_MOD : Agent can act ON Res -> allow WHEN act COUNT >= 1 WHEN act COUNT >= 2 ;

Output:
  Line 1: Duplicate modifier clause in rule 'DUP_MOD': 'threshold_mod' sub-key(s) ['action', 'limit'] specified more than once
```

## Command Line Interface

The AGSL CLI is provided in `src/rge/agsl/cli.py` and supports validation and evaluation commands.

### Validate Policy Files

Validates policy syntax and semantics, reporting line-numbered errors or printing parsed rules. The `--policy` option takes a single UTF-8 file. `rge validate` and `rge check` answer a folder, a file in another encoding or an empty `--agent`/`--action` with an error line and exit code 1; `python -m rge.agsl` shows a Python traceback for these.

```bash
python -m rge.agsl validate --policy src/rge/agy/policies/agy.agsl
```

Output:
```text
OK - 17 rule(s) parsed successfully.
  [ESC-README-WRITE] EVERYONE can write_file ON README.md -> escalate
  [ESC-README-DEL] EVERYONE can delete_file ON README.md -> escalate
  [DENY-PROTECTED-WRITE] EVERYONE cannot write_file ON Protected -> deny
  [DENY-PROTECTED-DEL] EVERYONE cannot delete_file ON Protected -> deny
  [ESC-INSTRUCTIONS-WRITE] EVERYONE can write_file ON AgentInstructions -> escalate
  [ESC-INSTRUCTIONS-DEL] EVERYONE can delete_file ON AgentInstructions -> escalate
  [ESC-RECURSIVE-DEL] EVERYONE can delete_recursive ON ANY -> escalate
  [ESC-GIT-PUSH] EVERYONE can git_push ON ANY -> escalate
  [ESC-GIT-CLEAN] EVERYONE can git_clean_force ON ANY -> escalate
  [ESC-GIT-STASH] EVERYONE can git_stash_push ON ANY -> escalate
  [ESC-GIT-RESET] EVERYONE can git_reset_hard ON ANY -> escalate
  [ESC-SEND-INPUT] EVERYONE can send_input ON ANY -> escalate
  [ESC-OPAQUE] EVERYONE can run_command_opaque ON ANY -> escalate
  [ALLOW-SCRIPT-DOCS] EVERYONE can script_write ON DocsDir -> allow
  [ESC-SCRIPT-PROTECTED] EVERYONE can script_write ON Protected -> escalate
  [ESC-SCRIPT-INSTRUCTIONS] EVERYONE can script_write ON AgentInstructions -> escalate
  [ESC-SCRIPT-UNINSPECTED] EVERYONE can script_uninspected ON ANY -> escalate
```

### Check Query Evaluation

Evaluates a specific query against a policy file and outputs the JSON decision.

```bash
python -m rge.agsl check --policy src/rge/agy/policies/agy.agsl --agent AnyAgent --action delete_file --resource Protected
```

Output:
```json
{
  "decision": "deny",
  "policy_ids": [
    "DENY-PROTECTED-DEL"
  ],
  "message": "Rule DENY-PROTECTED-DEL: deny delete_file on Protected"
}
```

The CLI builds a default context using `rge.shared.models.make_default_context`, which populates `timestamp` with the local time, `approval_state` with `{}`, and `action_counts` with `{}`. The CLI does not accept flags for timestamps, approvals, or action counts. As a result:
- Temporal rules evaluate against the current local wall-clock time.
- `WHEN APPROVED BY` rules never match from the CLI because approvals default to empty/false.
- `UNLESS APPROVED BY` rules always match from the CLI because the missing approval evaluates to unapproved. For example, with the rule `RULE ESC-GIT-PUSH : EVERYONE can git_push ON ANY -> escalate UNLESS APPROVED BY Supervisor ;` in a policy file, `python -m rge.agsl check --policy <file> --agent AnyAgent --action git_push --resource ANY` matches `ESC-GIT-PUSH` and returns decision `"escalate"`.
- Threshold rules with `COUNT >= 1` never match from the CLI because counts default to 0.

## Language Gotchas

### Allow Rules with WHEN APPROVED BY Have No Effect

Writing:
```agsl
RULE APPROVE-001 : Agent can purge ON Cache -> allow WHEN APPROVED BY Lead ;
```
has no effect on evaluation verdicts in any state. When `Lead` has approved, the rule matches and yields `allow`, which is already the engine default. When `Lead` has not approved, the rule fails to match and falls through to default `allow` anyway. To gate operations on approval, use:
```agsl
RULE APPROVE-001 : Agent must purge ON Cache -> escalate UNLESS APPROVED BY Lead ;
```

### Deny Priority Over Specificity

A wildcard deny rule (`EVERYONE cannot act ON ANY -> deny ;`) always beats any allow rule or default-allow because `deny` has absolute precedence (priority 2) over `allow` (priority 0). Defining a specific allow rule for an individual agent does not carve out an exception to a broader deny rule.

### No Action Wildcard

AGSL grammar does not provide an action wildcard (unlike principal `EVERYONE` or resource `ANY`). Specifying an asterisk in the action slot (e.g. `Agent can * ON Res -> allow ;`) raises `AGSLParseError`. Any action not explicitly named by an applicable rule falls through to default `allow`.

### Agent-Asserted Resource & Conservative Unspecified Matching

Resource-scoped rules match when the hook resolves the tool call's target to that resource string. The hooks classify each target path into a resource class (`DocsDir`, `Protected`, `AgentInstructions`, `External`) and also query the workspace-relative path. A call whose target cannot be determined, such as a plain shell command, is queried with resource `'ANY'` (treated as unspecified).

Under conservative matching, when `query.resource == 'ANY'`, the engine conservatively matches every `deny` and `escalate` rule for that action regardless of resource scope. Only an explicitly provided non-matching resource string (e.g. `"StagingDB"`) bypasses a specific rule under default-allow.

One exception: the targets `xargs` takes from its input (`find build -name '*.o' | xargs rm`) are queried with the resource `xargs-input`, not `ANY`. A rule on `ANY` applies to them (`EVERYONE cannot delete_file ON ANY -> deny` blocks the call), and so does a rule naming `xargs-input` itself; folder-scoped rules (`DocsDir`, `Protected`, `AgentInstructions`, a path) do not, because the targets are unknown. With the default rules such a call asks (`ESC-SCRIPT-UNINSPECTED`, "xargs runs a command with arguments RGE cannot see") unless its command only reads. Targets written in the call (`xargs -I{} cp {} docs/`) are classified as usual.

```python
from rge.agsl.engine import PolicyEngine
from rge.agsl.parser import parse_policy
from rge.shared.models import PolicyQuery, make_default_context

policy = """
RULE RES-001 : DeveloperAgent cannot delete_db ON ProductionDB -> deny ;
RULE ANY-001 : DeveloperAgent cannot drop_table ON ANY -> deny ;
"""
engine = PolicyEngine(rules=parse_policy(policy))

# Case 1: Omitted/unspecified resource ('ANY') conservatively matches deny rule RES-001
q_omitted = PolicyQuery(agent_id="DeveloperAgent", action="delete_db", resource="ANY", context=make_default_context())
d_omitted = engine.check(q_omitted)
print("Case 1 (omitted resource):", d_omitted.decision, d_omitted.policy_ids)

# Case 2: Explicit unmatched resource ('StagingDB') falls through to default-allow
q_wrong = PolicyQuery(agent_id="DeveloperAgent", action="delete_db", resource="StagingDB", context=make_default_context())
d_wrong = engine.check(q_wrong)
print("Case 2 (unmatched resource):", d_wrong.decision, d_wrong.policy_ids or "default")

# Case 3: Exact resource ('ProductionDB') matches and is denied
q_exact = PolicyQuery(agent_id="DeveloperAgent", action="delete_db", resource="ProductionDB", context=make_default_context())
d_exact = engine.check(q_exact)
print("Case 3 (exact resource):", d_exact.decision, d_exact.policy_ids)

# Case 4: Role-based rule using ON ANY denies regardless of resource target
q_any = PolicyQuery(agent_id="DeveloperAgent", action="drop_table", resource="ANY", context=make_default_context())
d_any = engine.check(q_any)
print("Case 4 (ON ANY rule):", d_any.decision, d_any.policy_ids)
```

Execution output:
```text
Case 1 (omitted resource): deny ['RES-001']
Case 2 (unmatched resource): allow default
Case 3 (exact resource): deny ['RES-001']
Case 4 (ON ANY rule): deny ['ANY-001']
```

### Approval by EVERYONE Literal Semantics

The grammar production `approval_mod: ("WHEN" | "UNLESS") "APPROVED" "BY" (IDENTIFIER | EVERYONE)` permits `EVERYONE` as an approver identifier. In `Rule._check_approval`, the engine performs a literal lookup for the string `"EVERYONE"` in `approval_state` (`approval_state.get("EVERYONE", False)`). It does not evaluate unanimous multi-agent approval or aggregate approvals across individual callers; it tests solely whether a single approval flag named `"EVERYONE"` is truthy in the supplied `approval_state`.

```python
from rge.agsl.engine import PolicyEngine
from rge.agsl.parser import parse_policy
from rge.shared.models import PolicyQuery, make_default_context

policy = """
RULE ESC-001 : RemediationAgent must purge_cache ON ProductionCache
    -> escalate UNLESS APPROVED BY EVERYONE ;
"""
engine = PolicyEngine(rules=parse_policy(policy))

# Case A: approval_state contains literal key "EVERYONE" -> rule does not match, falls through to allow
ctx_everyone = make_default_context(approval_state={"EVERYONE": True})
q_everyone = PolicyQuery(agent_id="RemediationAgent", action="purge_cache", resource="ProductionCache", context=ctx_everyone)
d_everyone = engine.check(q_everyone)
print("Case A (EVERYONE=True):", d_everyone.decision, d_everyone.policy_ids or "default")

# Case B: approval_state contains specific agent key -> "EVERYONE" is missing, rule matches and escalates
ctx_agent = make_default_context(approval_state={"ManagerAgent": True})
q_agent = PolicyQuery(agent_id="RemediationAgent", action="purge_cache", resource="ProductionCache", context=ctx_agent)
d_agent = engine.check(q_agent)
print("Case B (ManagerAgent=True):", d_agent.decision, d_agent.policy_ids)
```

Execution output:
```text
Case A (EVERYONE=True): allow default
Case B (ManagerAgent=True): escalate ['ESC-001']
```
