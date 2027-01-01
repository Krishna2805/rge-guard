"""CLI entry point for the rge command line tool."""

from __future__ import annotations

import argparse
import io
import os
import sys
from pathlib import Path
from typing import Sequence


def _cmd_validate(args: argparse.Namespace) -> int:
    policy_path = getattr(args, "policy", None) or getattr(args, "policy_pos", None)
    if not policy_path:
        print("Error: policy file argument is required", file=sys.stderr)
        return 2

    path = Path(policy_path)
    if not path.exists():
        print(f"Error: policy file not found: {path}", file=sys.stderr)
        return 1
    if path.is_dir():
        print(f"Error: {path} is a folder; name the rule file in it", file=sys.stderr)
        return 1

    from rge.agsl.parser import AGSLParseError, AGSLSemanticError, parse_policy

    try:
        text = path.read_text(encoding="utf-8-sig")  # tolerate a UTF-8 BOM
        rules = parse_policy(text)
    except UnicodeDecodeError:
        print(f"Error: {path} is not UTF-8 text; save it as UTF-8 (Notepad: Save as, Encoding)", file=sys.stderr)
        return 1
    except (AGSLParseError, AGSLSemanticError) as exc:
        print(f"INVALID - {exc}", file=sys.stderr)
        return 1

    print(f"OK - {len(rules)} rule(s) parsed successfully.")
    for rule in rules:
        print(
            f"  [{rule.id}] {rule.principal} {rule.verb} {rule.action} "
            f"ON {rule.resource} -> {rule.effect}"
        )

    from rge.agy.hook import policy_support

    support = policy_support(rules, "Claude Code" if Path(os.path.abspath(path)).parent.name.lower() == ".claude" else "Antigravity")
    for err in support.errors:  # the two hooks differ on unsupported policies
        print(f"WARNING: {err} - the Antigravity hook would deny every call; the Claude Code hook records "
              "not_evaluated (log-only) or asks about every call (enforce)", file=sys.stderr)
    for warn in support.warnings:
        print(f"WARNING: {warn}", file=sys.stderr)
    for warn in ([] if support.errors else _default_coverage_warnings(path, rules)):
        print(f"WARNING: {warn}", file=sys.stderr)

    return 0


def _default_coverage_warnings(path: Path, rules: Sequence[object]) -> list[str]:
    """Warn on defaults left uncovered by `.claude/rge.agsl` or `.agents/rge.agsl` (which replace defaults)."""
    path = Path(os.path.abspath(path))  # abspath keeps a linked file's folder name
    if path.name.lower() != "rge.agsl" or path.parent.name.lower() not in (".claude", ".agents"):
        return []
    from rge.agsl.coverage import QUALIFIER, describe, missing_defaults
    from rge.agsl.parser import parse_policy
    from rge.agy.hook import builtin_escalation

    if path.parent.name.lower() == ".claude":
        from rge.cc.hook import BUNDLED_POLICY
        default_text, principals, host = BUNDLED_POLICY.read_text(encoding="utf-8"), ("ClaudeCodeAgent",), "Claude Code"
    else:
        from rge.agy.install import DEFAULT_POLICY_TEMPLATE
        default_text, principals, host = DEFAULT_POLICY_TEMPLATE, ("AntigravityAgent",), "Antigravity"
    return [f"no rule for the {host} default {describe(r, builtin_escalation)} ({QUALIFIER}); this file replaces "
            f"the {host} defaults" for r in missing_defaults(rules, parse_policy(default_text), principals)]


def _cmd_check(args: argparse.Namespace) -> int:
    from rge.agsl.cli import cmd_check

    cmd_check(args)
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    from rge.agy.hook import main as hook_main

    return hook_main()


def _cmd_init(args: argparse.Namespace) -> int:
    from rge.agy.install import install

    return install(project_dir=args.project_dir, force=args.force)


def _cmd_uninstall(args: argparse.Namespace) -> int:
    from rge.agy.install import uninstall

    return uninstall(project_dir=args.project_dir, dry_run=args.dry_run, home=args.home)


def _cmd_logs(args: argparse.Namespace) -> int:
    """Remove RGE log files dated before today for both hosts."""
    from datetime import datetime

    from rge.shared.logfiles import HOSTS, host_dir, prune_folder

    home = args.home or os.path.expanduser("~")
    today = datetime.now().date()
    dry = args.dry_run
    print(f"{'Would remove' if dry else 'Removing'} RGE log files dated before {today}; today's and later files "
          "are kept.")
    rc = 0
    for host in HOSTS:
        res = prune_folder(host_dir(home, host), before=today, dry_run=dry)
        if res.missing:
            print(f"{host}: no log folder ({res.folder}).")
            continue
        for path in res.would_delete:
            print(f"Would delete {path}")
        for path in res.deleted:
            print(f"Deleted {path}")
        for line in res.skipped:
            print(f"Kept: {line}")
        for line in res.failed:
            print(f"Error: could not delete {line}", file=sys.stderr)
            rc = 1
        if res.refused:
            print(f"Error: {res.refused}; nothing (more) was deleted in {res.folder}.", file=sys.stderr)
            rc = 1
        n = len(res.would_delete) if dry else len(res.deleted)
        print(f"{host}: {n} file{'' if n == 1 else 's'} {'would be ' if dry else ''}deleted.")
    return rc


def _cmd_cc(args: argparse.Namespace) -> int:
    from rge.cc import install as ci

    if args.cc_command == "hook":
        from rge.cc.hook import main as cc_main

        return cc_main(sys.stdin, sys.stdout, sys.stderr, mode="enforce")
    if args.cc_command == "install":
        mode = "enforce" if args.enforce else ("log-only" if args.log_only else None)  # None keeps the current mode
        return ci.install(scope=args.scope, project_dir=args.project_dir, home=args.home, dry_run=args.dry_run,
                          self_test=not args.no_self_test, mode=mode)
    if args.cc_command == "rules":
        return ci.write_starter_rules(project_dir=args.project_dir, force=args.force, dry_run=args.dry_run)
    if args.cc_command == "uninstall":
        return ci.uninstall(scope=args.scope, project_dir=args.project_dir, home=args.home, dry_run=args.dry_run)
    return ci.status(project_dir=args.project_dir, home=args.home)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for rge."""
    parser = argparse.ArgumentParser(
        prog="rge",
        description="RGE Guard (rge): checks AI coding agent tool calls against a rule file.",
    )
    import rge

    parser.add_argument("-V", "--version", action="version", version=f"rge {rge.__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_validate = subparsers.add_parser(
        "validate",
        help="Parse a policy file and report errors and hook compatibility warnings.",
    )
    p_validate.add_argument(
        "policy_pos",
        nargs="?",
        default=None,
        metavar="policy",
        help="Path to the AGSL policy file.",
    )
    p_validate.add_argument(
        "--policy",
        default=None,
        help="Path to the AGSL policy file.",
    )
    p_validate.set_defaults(func=_cmd_validate)

    p_check = subparsers.add_parser(
        "check",
        help="Evaluate a query against a policy file.",
    )
    p_check.add_argument("--policy", required=True, help="Path to the AGSL policy file.")
    p_check.add_argument("--agent", required=True, help="Agent ID (principal).")
    p_check.add_argument("--action", required=True, help="Action name.")
    p_check.add_argument("--resource", required=True, help="Resource name.")
    p_check.set_defaults(func=_cmd_check)

    p_hook = subparsers.add_parser(
        "hook",
        help="Run the Antigravity pre-tool hook.",
    )
    p_hook.set_defaults(func=_cmd_hook)

    p_init = subparsers.add_parser(
        "init",
        help="Initialize Antigravity pre-tool hook files in a project.",
    )
    p_init.add_argument(
        "project_dir",
        nargs="?",
        default=".",
        help="Project directory to initialize (default: current directory).",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Update RGE's entry and rge_hook.cmd in a project that already has them; other entries in hooks.json are "
        "kept, and so is your rule file.",
    )
    p_init.set_defaults(func=_cmd_init)

    p_uninstall = subparsers.add_parser(
        "uninstall",
        help="Remove what rge init wrote (Antigravity): the hooks.json entry, the wrapper and an unchanged default "
        "rule file. The audit log and a rule file you changed are kept.",
    )
    p_uninstall.add_argument("project_dir", nargs="?", default=".",
                             help="Project directory (default: current directory).")
    p_uninstall.add_argument("--dry-run", action="store_true", help="Show what would be removed without removing it.")
    p_uninstall.add_argument("--home", default=None, help=argparse.SUPPRESS)
    p_uninstall.set_defaults(func=_cmd_uninstall)

    p_logs = subparsers.add_parser("logs", help="RGE's log files (~/.rge/logs).")
    logs_sub = p_logs.add_subparsers(dest="logs_command", required=True)
    sp = logs_sub.add_parser("prune", help="Delete every RGE log file dated before today, for both hosts. "
                             "Today's file is never deleted; settings backups are not touched.")
    sp.add_argument("--dry-run", action="store_true", help="Show what would be deleted without deleting it.")
    sp.add_argument("--home", default=None, help=argparse.SUPPRESS)
    sp.set_defaults(func=_cmd_logs)

    p_cc = subparsers.add_parser("cc", help="Claude Code hook: install, uninstall, status, rules, hook.")
    cc_sub = p_cc.add_subparsers(dest="cc_command", required=True)
    for name, help_text in (
        ("install", "Register the RGE hook in a Claude Code settings file; it blocks and asks unless --log-only."),
        ("uninstall", "Remove the RGE hook entries (other settings and hooks are kept)."),
        ("status", "Show where the RGE hook is registered and when it last logged."),
    ):
        sp = cc_sub.add_parser(name, help=help_text)
        sp.add_argument("project_dir", nargs="?", default=".", help="Project folder (default: current folder).")
        sp.add_argument("--home", default=None, help=argparse.SUPPRESS)
        if name != "status":
            scopes = ["local", "project", "user"] + (["all"] if name == "uninstall" else [])
            sp.add_argument(
                "--scope",
                choices=scopes,
                default="local",
                help="local: <project>/.claude/settings.local.json (default); project: <project>/.claude/settings.json "
                "(shared); user: ~/.claude/settings.json (every project)" + ("; all: every one" if name == "uninstall" else ""),
            )
            sp.add_argument("--dry-run", action="store_true", help="Show the change without writing it.")
        if name == "install":
            sp.add_argument("--no-self-test", action="store_true", help="Skip running the registered command once.")
            mx = sp.add_mutually_exclusive_group()
            mx.add_argument("--enforce", action="store_true",
                            help="Let the rules block and ask (the default). Needed only to leave --log-only.")
            mx.add_argument("--log-only", action="store_true", help="Only log what RGE would decide; never block or ask.")
        sp.set_defaults(func=_cmd_cc)
    sp = cc_sub.add_parser("rules", help="Write <project>/.claude/rge.agsl, a copy of the bundled rules to edit "
                           "(it replaces the bundled rules for that project).")
    sp.add_argument("project_dir", nargs="?", default=".", help="Project folder (default: current folder).")
    sp.add_argument("--force", action="store_true", help="Replace an existing file (it is saved next to it first).")
    sp.add_argument("--dry-run", action="store_true", help="Show what would be written without writing it.")
    sp.set_defaults(func=_cmd_cc)
    sp = cc_sub.add_parser("hook", help="Run the Claude Code hook on one payload from stdin (for testing).")
    sp.set_defaults(func=_cmd_cc)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for rge; returns exit code."""
    for stream in (sys.stdout, sys.stderr):  # a letter the console or a file cannot show is no reason to fail
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = build_parser()

    if argv is None:
        argv = sys.argv[1:]

    try:
        args = parser.parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)

    try:
        ret = args.func(args)
        return ret if isinstance(ret, int) else 0
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (1 if exc.code else 0)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
