"""Antigravity pre-tool hook stateless decision function with fail-closed main."""

from __future__ import annotations

import io
import json
import os
import re
import sys
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Sequence

import rge
from rge.agsl.engine import PolicyEngine
from rge.agsl.parser import parse_policy
from rge.agsl.rules import Rule
from rge.agy.adapter import _sanitize_resource, adapt
from rge.agy.paths import PathConfig, _path_cache_scope, antigravity_hook_files
from rge.shared.logfiles import append_record
from rge.shared.models import PolicyQuery, make_default_context

__all__ = [
    "HookDecision",
    "PolicySupportReport",
    "decide",
    "main",
    "policy_support",
    "validate_output",
]


@dataclass(frozen=True)
class PolicySupportReport:
    errors: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


@dataclass(frozen=True)
class HookDecision:
    decision: str
    reason: str | None = None
    rule_id: str | None = None
    action: str = "none"
    resource_class: str = "none"
    detail: str = ""  # script findings (file, line, zone value, receiver) behind a script_* decision

    def to_dict(self) -> dict[str, str]:
        out = {"decision": self.decision}
        if self.reason is not None:
            out["reason"] = self.reason
        return out


_CLASS_RESOURCES = frozenset({"DocsDir", "Protected", "AgentInstructions", "External", "ANY"})
_KNOWN_ACTIONS = frozenset({
    "write_file",
    "read_file",
    "list_dir",
    "search_files",
    "run_command",
    "run_command_opaque",
    "mcp_call",
    "search_web",
    "read_url_content",
    "open_browser_url",
    "browser_subagent",
    "invoke_subagent",
    "send_message",
    "manage_task",
    "send_input",
    "delete_file",
    "delete_recursive",
    "git_push",
    "schedule",
    "define_subagent",
    "manage_subagents",
    "list_resources",
    "read_resource",
    "generate_image",
    "ask_question",
    "ask_permission",
    "list_permissions",
    "search_marketplace",
    "list_plugin_accounts",
    "finish",
    "unknown_tool",
    "command_status",
    "send_command_input",
    "read_terminal",
    "view_file_outline",
    "view_code_item",
    "find_by_name",
    "codebase_search",
    "search_in_file",
    "delete_directory",
    "move",
    "shell_exec",
    "notify_user",
    "tool_search",
    "edit_notebook",
    "execute_notebook",
    "read_notebook",
    "run_extension_code",
    "restart_dev_server",
    "script_write",
    "script_uninspected",
})
# Built-in escalation when no rule matches (explicit allow rules still opt out).
_BUILTIN_ESCALATE = frozenset({"script_write", "script_uninspected"})
BUILTIN_SCRIPT_RULE = "RGE-BUILTIN-SCRIPT"
BUILTIN_INSTRUCTIONS_RULE = "RGE-BUILTIN-INSTRUCTIONS"


def builtin_escalation(action: str, resource: str) -> str | None:
    """Return the built-in escalation rule ID when no rule matches, or None.

    Escalates scripts touching docs/protected paths or unreadable scripts (`RGE-BUILTIN-SCRIPT`), and writes/deletes
    of agent instruction files (`RGE-BUILTIN-INSTRUCTIONS`). Any explicit rule (including allow) takes precedence.
    """
    if action in _BUILTIN_ESCALATE:
        return BUILTIN_SCRIPT_RULE
    if action in ("write_file", "delete_file") and resource == "AgentInstructions":
        return BUILTIN_INSTRUCTIONS_RULE
    return None
_GIT_ACTION_RE = re.compile(r"^git_[a-z0-9_]+$")
_BROWSER_ACTION_RE = re.compile(r"^browser_[a-z0-9_]+$")


def path_as_queried(resource: str) -> str:
    """A path as the hooks ask for it: `README.md` and `readme.md`, `src` and `./src/`, `db/001.sql` and `db/_001.sql` are the same."""
    if resource in _CLASS_RESOURCES:
        return resource
    return "/".join(_sanitize_resource(x) for x in resource.split("/") if x not in ("", ".")) or resource.lower()


def as_queried(rules: Sequence[Rule]) -> list[Rule]:
    return [replace(r, resource=path_as_queried(r.resource)) for r in rules]


def policy_support(policy: Sequence[Rule] | str, host: str = "Antigravity") -> PolicySupportReport:
    """Validate policy rules for hook-mode compatibility."""
    rules = parse_policy(policy) if isinstance(policy, str) else list(policy)
    errors: list[str] = []
    warnings: list[str] = []

    for rule in rules:
        mod = rule.modifier or {}
        if "threshold_mod" in mod:
            errors.append(f"Rule {rule.id}: COUNT threshold modifier not supported in hook mode")
        if "approval_mod" in mod:
            appr = mod["approval_mod"]
            if not appr.get("negative", False):
                errors.append(f"Rule {rule.id}: WHEN APPROVED BY modifier not supported in hook mode")
            elif rule.verb == "cannot" or rule.effect == "deny":
                warnings.append(f"Rule {rule.id}: 'cannot ... UNLESS APPROVED BY' deny can never be lifted in hook mode")
        if (
            rule.action not in _KNOWN_ACTIONS
            and not _GIT_ACTION_RE.match(rule.action)
            and not _BROWSER_ACTION_RE.match(rule.action)
        ):
            warnings.append(
                f"Rule {rule.id}: action '{rule.action}' is never emitted by the {host} adapter for any known tool"
            )

        if rule.action == "script_write" and rule.resource not in _CLASS_RESOURCES:
            warnings.append(f"Rule {rule.id}: script_write works for DocsDir, Protected and AgentInstructions only; what a script does to '{rule.resource}' is not checked")

        cls = next((c for c in _CLASS_RESOURCES if c.lower() == rule.resource.lower()), None)
        if cls and cls != rule.resource:
            warnings.append(f"Rule {rule.id}: '{rule.resource}' is read as a file or folder of that name; if you mean RGE's {cls}, write it as {cls}")

    return PolicySupportReport(errors=tuple(errors), warnings=tuple(warnings))


BLOCKED = "Do not retry or work around it. Tell the user what was blocked; only they can change the rules"
_IN_WORDS = {
    "git_push": "git push", "git_clean_force": "git clean", "git_stash_push": "git stash",
    "git_reset_hard": "undoing uncommitted changes (git reset --hard, checkout or restore of files)", "delete_recursive": "a recursive delete",
    "run_command_opaque": "a command built at run time, which RGE cannot read", "send_input": "typing into a running terminal",
    "script_uninspected": "a script RGE cannot read", "run_command": "running a command", "mcp_call": "an MCP tool call",
}
_PLACES = {"DocsDir": "docs", "Protected": "a protected file (agent settings, rules or RGE itself)",
           "AgentInstructions": "an agent instruction file", "External": "a file outside the project", "ANY": "files in this project"}


def in_words(queries: Sequence[Any], best: Any) -> str:
    """What a stopped call does, in plain words: `git push`, `writing docs/a.md`."""
    verb = {"write_file": "writing", "delete_file": "deleting", "read_file": "reading"}.get(best.action)
    if verb is None:
        return _IN_WORDS.get(best.action) or str(best.action).replace("_", " ")
    place = best.resource
    if best.display == "a whole drive":
        return "deleting a whole drive"
    if place in _PLACES:
        # the queries of one path follow each other: its class, then its name in the project
        after = [q for q in list(queries)[list(queries).index(best) + 1 :][:2] if q.action == best.action]
        name = next((q.resource for q in after if q.resource not in _PLACES), "")
        parts = name.split("/")
        fits = {"DocsDir": parts[0] == "docs", "AgentInstructions": parts[-1] == "claude.md" or "skills" in parts or "rules" in parts
                or "commands" in parts, "Protected": bool({".agents", ".agent", ".claude"} & set(parts))}
        place = name if name and fits.get(place) else _PLACES[place]
    return f"{verb} {place}"


_REPAIR = "Every call is blocked until {}."


def _format_reason(decision: str, rule_ids: str, engine_msg: str, after: str | None = None) -> str:
    """``after``: what to do about a block, when it is not a rule of the user's file that blocks."""
    if decision == "force_ask":
        raw = f"RGE approval required [{rule_ids}]: {engine_msg}"
    else:
        raw = f"RGE POLICY BLOCK [{rule_ids}]: {engine_msg}. {after or BLOCKED + ' (.agents/rge.agsl).'}"

    # ASCII only: em dash -> "-", other non-ASCII -> "?"
    s = raw.replace("\u2014", "-")
    s = "".join(c if ord(c) < 128 else "?" for c in s)
    # Control characters and newlines -> single space
    s = "".join(" " if (ord(c) < 32 or ord(c) == 127) else c for c in s)
    # Collapse consecutive spaces
    s = re.sub(r"\s+", " ", s).strip()
    return s[:400]


_SCRIPT_ACTIONS = ("script_write", "script_uninspected")
_EVIDENCE_LINE = re.compile(r" line \d+: ")


# In a sanitised path `api_key=x_y` became `api_key_x_y`; redact up to the next path separator.
_DETAIL_SECRET = re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[_=:-]+)[^/\\\s'\"]+")


def script_detail(queries: Sequence[Any], best: Any) -> str:
    """Return up to three redacted script findings for a script_* or script-write decision, or ''."""
    action = getattr(best, "action", "")
    evidence_only = action in ("write_file", "delete_file")  # a sure protected write found in a script
    if action not in _SCRIPT_ACTIONS and not evidence_only:
        return ""
    out: list[str] = []
    for q in queries:
        d = q.display
        if evidence_only and not _EVIDENCE_LINE.search(d or ""):
            continue
        if q.action == best.action and d and d not in ("ANY", q.resource) and d not in out:
            out.append(d)
    if not out:
        return ""
    try:
        from rge.cc.hook import _RESOURCE_SECRET, _redact

        out = [_DETAIL_SECRET.sub(r"\1[REDACTED]", _RESOURCE_SECRET.sub(r"\1[REDACTED]", _redact(d))) for d in out]
    except Exception:  # pragma: no cover - redaction is best effort; the text is still bounded
        pass
    per = max(60, 300 // min(len(out), 3))
    shown = [d if len(d) <= per else d[: per - 3] + "..." for d in out[:3]]
    return "; ".join(shown) + (f" (+{len(out) - 3} more)" if len(out) > 3 else "")


def validate_output(data: dict[str, Any]) -> bool:
    if not isinstance(data, dict):
        return False
    if not set(data.keys()).issubset({"decision", "reason"}):
        return False
    if data.get("decision") not in {"allow", "deny", "force_ask"}:
        return False
    return True


def decide(
    payload: Any,
    policy_text: str | None,
    now: datetime,
    *,
    home: str,
    package_dir: str,
    claude_config_dir: str | None = None,
) -> HookDecision:
    """Stateless, pure pre-tool hook decision function. ``claude_config_dir``: Claude Code's CLAUDE_CONFIG_DIR."""
    try:
        eval_now = now

        if not isinstance(payload, dict):
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "policy", "Payload must be a JSON object"),
                rule_id="policy",
            )

        ws_paths = payload.get("workspacePaths")
        if not isinstance(ws_paths, list) or not ws_paths or not all(isinstance(p, str) and p.strip() for p in ws_paths):
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "policy", "Missing or empty workspacePaths"),
                rule_id="policy",
            )

        tool_call = payload.get("toolCall")
        if not isinstance(tool_call, dict) or not isinstance(tool_call.get("name"), str) or not tool_call.get("name"):
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "policy", "Missing or invalid toolCall name"),
                rule_id="policy",
            )
        if not isinstance(tool_call.get("args"), dict):
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "policy", "toolCall.args must be a dictionary"),
                rule_id="policy",
            )

        if policy_text is None:
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "policy", "Missing policy file (.agents/rge.agsl)", _REPAIR.format(
                    "it is back: the user can run `rge init --force` for this project")),
                rule_id="policy",
            )

        try:
            rules = as_queried(parse_policy(policy_text))
        except Exception as exc:
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "policy", f"Unparsable policy (.agents/rge.agsl): {str(exc)[:160]}", _REPAIR.format(
                    "the user has corrected it; `rge validate .agents/rge.agsl` shows the error")),
                rule_id="policy",
            )

        support_report = policy_support(rules)
        if not support_report.ok:
            first_err = support_report.errors[0]
            m = re.search(r"Rule\s+([\w-]+):", first_err)
            err_rule_id = m.group(1) if m else "policy"
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", err_rule_id, first_err, _REPAIR.format(
                    "the user has corrected .agents/rge.agsl; `rge validate .agents/rge.agsl` shows the error")),
                rule_id=err_rule_id,
            )

        with _path_cache_scope():
            cfg = PathConfig(
                workspace_roots=tuple(ws_paths),
                # Claude Code's settings and rules: an agent must not switch off the other one's RGE
                claude_dirs=(os.path.join(home, ".claude"), claude_config_dir or ""),
                hook_dirs=antigravity_hook_files(home),
                protected_names=(".claude",),
                artifact_dir=payload.get("artifactDirectoryPath"),
                ide_user_dir=os.path.join(home, ".gemini"),
                governance_dirs=(package_dir, os.path.join(home, ".rge")),  # ~/.rge is RGE's own folder
                home_dir=home,
            )
            adapt_res = adapt(payload, cfg)

        # An adapter failure must deny whatever the policy contains (its placeholder query
        # write_file ON Protected is denied only if the policy happens to have such a rule).
        if adapt_res.summary == "adapter-error":
            return HookDecision(
                decision="deny",
                reason=_format_reason("deny", "adapter", "Adapter error: the tool call could not be classified"),
                rule_id="adapter",
            )

        if not adapt_res.queries:
            return HookDecision(decision="allow", rule_id=None, action="none", resource_class="none")

        # Strictest wins: deny > escalate > allow
        engine = PolicyEngine(rules=rules, default_decision="allow")
        priority_map = {"deny": 2, "escalate": 1, "allow": 0}

        best_priority = -1
        best_decision = None
        best_query = adapt_res.queries[0]

        for q in adapt_res.queries:
            ctx = make_default_context(
                timestamp=eval_now,
                approval_state={},
                action_counts={},
                risk_score=0.0,
            )
            query = PolicyQuery(
                agent_id="AntigravityAgent",
                action=q.action,
                resource=q.resource,
                context=ctx,
            )
            d = engine.check(query)
            builtin = builtin_escalation(q.action, q.resource) if d.decision == "allow" and not d.policy_ids else None
            if builtin:
                d = SimpleNamespace(
                    decision="escalate",
                    policy_ids=[builtin],
                    message=f"Rule {builtin}: escalate {q.action} on {q.resource} (built-in default)",
                )
            prio = priority_map.get(d.decision, 0)
            if prio > best_priority:
                best_priority = prio
                best_decision = d
                best_query = q
                if prio == 2:  # strict deny wins immediately
                    break

        if best_decision is None or best_decision.decision == "allow":
            return HookDecision(
                decision="allow",
                rule_id=None,
                action=best_query.action,
                resource_class=best_query.resource,
            )

        rule_ids = ", ".join(best_decision.policy_ids) if best_decision.policy_ids else "policy"
        detail = script_detail(adapt_res.queries, best_query)
        message = detail or in_words(adapt_res.queries, best_query)  # name offending script line when available

        if best_decision.decision == "deny":
            reason = _format_reason("deny", rule_ids, message)
            return HookDecision(
                decision="deny",
                reason=reason,
                rule_id=rule_ids,
                action=best_query.action,
                resource_class=best_query.resource,
                detail=detail,
            )

        reason = _format_reason("force_ask", rule_ids, message)
        return HookDecision(
            decision="force_ask",
            reason=reason,
            rule_id=rule_ids,
            action=best_query.action,
            resource_class=best_query.resource,
            detail=detail,
        )

    except Exception as exc:
        return HookDecision(
            decision="deny",
            reason=_format_reason("deny", "policy", f"Internal evaluation error: {exc}"),
            rule_id="policy",
        )


def _log_dir(home: str) -> str:
    return os.path.join(home, ".rge", "logs", "antigravity")


def main(
    stdin_stream: io.TextIOBase | None = None,
    stdout_stream: io.TextIOBase | None = None,
    now: datetime | None = None,
    policy_loader: Any | None = None,
    *,
    home: str | None = None,
    package_dir: str | None = None,
    log_dir: str | None = None,
) -> int:
    """Fail-closed main entry point for the Antigravity pre-tool hook."""
    out_stream = stdout_stream if stdout_stream is not None else sys.stdout
    fallback_deny = json.dumps(
        {
            "decision": "deny",
            "reason": _format_reason("deny", "policy", "Internal hook execution error"),
        },
        ensure_ascii=True,
    )

    try:
        resolved_home = home if home is not None else os.path.expanduser("~")
        resolved_package_dir = (
            package_dir
            if package_dir is not None
            else str(Path(rge.__file__).resolve().parent)
        )
        current_time = now if now is not None else datetime.now().astimezone()

        if stdin_stream is not None:
            raw_input = stdin_stream.read()
        else:
            try:
                buf = getattr(sys.stdin, "buffer", None)
                if buf is not None:
                    raw_bytes = buf.read()
                    raw_input = raw_bytes.decode("utf-8-sig")
                else:
                    raw_input = sys.stdin.read()
            except UnicodeDecodeError:
                out_dict = {
                    "decision": "deny",
                    "reason": _format_reason("deny", "policy", "Invalid UTF-8 input"),
                }
                out_stream.write(json.dumps(out_dict, ensure_ascii=True) + "\n")
                out_stream.flush()
                return 0

        payload: Any = None
        if raw_input.strip():
            try:
                payload = json.loads(raw_input)
            except Exception:
                payload = None

        workspace: str | None = None
        if isinstance(payload, dict):
            ws_paths = payload.get("workspacePaths")
            if isinstance(ws_paths, list) and ws_paths and isinstance(ws_paths[0], str):
                workspace = ws_paths[0]

        policy_text: str | None = None
        not_utf8 = False
        if policy_loader is not None:
            policy_text = policy_loader(workspace)
        elif workspace is not None:
            policy_file = os.path.join(workspace, ".agents", "rge.agsl")
            if os.path.isfile(policy_file):
                try:
                    policy_text = Path(policy_file).read_text(encoding="utf-8-sig")
                except UnicodeDecodeError:
                    not_utf8 = True

        decision = HookDecision(decision="deny", rule_id="policy", reason=_format_reason(
            "deny", "policy", "The rule file .agents/rge.agsl is not UTF-8 text",
            _REPAIR.format("the user has saved it as UTF-8 (Notepad: Save as, Encoding)"))) if not_utf8 else decide(
            payload,
            policy_text,
            now=current_time,
            home=resolved_home,
            package_dir=resolved_package_dir,
            claude_config_dir=os.environ.get("CLAUDE_CONFIG_DIR", "").strip() or None,
        )
        out_dict = decision.to_dict()

        if not validate_output(out_dict):
            out_dict = {
                "decision": "deny",
                "reason": _format_reason("deny", "policy", "Output validation failed"),
            }

        # Best-effort audit log before writing stdout (a failure after stdout would make the wrapper print a deny line).
        try:
            tool_call = payload.get("toolCall") if isinstance(payload, dict) else None
            audit_entry = {
                "time": current_time.isoformat(),
                "workspace": workspace or "",
                "tool": tool_call.get("name", "") if isinstance(tool_call, dict) else "",
                "action": decision.action,
                "resource_class": decision.resource_class,
                "verdict": out_dict["decision"],
                "rule_id": decision.rule_id or "",
            }
            if decision.detail:
                audit_entry["detail"] = decision.detail
            append_record(log_dir or _log_dir(resolved_home), audit_entry, current_time, prune=log_dir is None)
        except Exception:
            pass

        out_stream.write(json.dumps(out_dict, ensure_ascii=True) + "\n")
        out_stream.flush()
        return 0

    except Exception:
        out_stream.write(fallback_deny + "\n")
        out_stream.flush()
        return 0


if __name__ == "__main__":
    sys.exit(main())
