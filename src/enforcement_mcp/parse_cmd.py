"""CLI subcommand: parse enforcement tool output into structured JSON.

    getenforce | enforcement-mcp parse getenforce

Reads stdin, dispatches to one of the existing parsers, prints JSON on stdout.
No new dependencies: stdlib only (argparse wiring lives in __init__.py).
"""

from __future__ import annotations

import dataclasses
import enum
import importlib
import json
import sys
from pathlib import Path

# parser name -> (module under enforcement_mcp.parsers, function)
PARSERS: dict[str, tuple[str, str]] = {
    "getenforce": ("selinux_cli", "parse_getenforce"),
    "getsebool": ("selinux_cli", "parse_getsebool"),
    "matchpathcon": ("selinux_cli", "parse_matchpathcon"),
    "semanage-login": ("selinux_cli", "parse_semanage_login"),
    "sesearch-allow": ("selinux_cli", "parse_sesearch_allow"),
    "fapolicyd-dumpdb": ("fapolicyd_cli", "parse_fapolicyd_dumpdb"),
    "fapolicyd-list": ("fapolicyd_cli", "parse_fapolicyd_list"),
    "fapolicyd-rules": ("fapolicyd_cli", "parse_fapolicyd_rules"),
    "aide-check": ("aide_cli", "parse_aide_check"),
    "avc-denials": ("ausearch", "parse_avc_denials"),
    "fanotify-denials": ("ausearch", "parse_fanotify_denials"),
}


class _Encoder(json.JSONEncoder):
    """Encode dataclasses, enums, sets and Paths.

    The parsers return dataclass models, not plain dicts, so the default
    json encoder cannot serialise them.
    """

    def default(self, o):  # noqa: D102 - inherited contract
        if dataclasses.is_dataclass(o) and not isinstance(o, type):
            return dataclasses.asdict(o)
        if isinstance(o, enum.Enum):
            return o.value
        if isinstance(o, (set, frozenset)):
            return sorted(o)
        if isinstance(o, Path):
            return str(o)
        return super().default(o)


def _usage(out=sys.stdout) -> None:
    print("Usage: enforcement-mcp parse <parser-name>", file=out)
    print("\nAvailable parsers:", file=out)
    for name in sorted(PARSERS):
        module, func = PARSERS[name]
        print(f"  {name:<18} ({module}.{func})", file=out)
    print("\nReads from stdin, writes structured JSON to stdout.", file=out)
    print("Example: getenforce | enforcement-mcp parse getenforce", file=out)


def cmd_parse(parser_name: str | None = None) -> None:
    """Entry point for `enforcement-mcp parse`."""
    if not parser_name:
        _usage()
        sys.exit(1)

    if parser_name not in PARSERS:
        print(f"Error: unknown parser {parser_name!r}", file=sys.stderr)
        _usage(sys.stderr)
        sys.exit(2)

    module_name, func_name = PARSERS[parser_name]

    try:
        module = importlib.import_module(f".parsers.{module_name}", package="enforcement_mcp")
    except ImportError as exc:
        print(f"Error: cannot import parser module {module_name!r}: {exc}", file=sys.stderr)
        sys.exit(3)

    parse_fn = getattr(module, func_name, None)
    if parse_fn is None:
        print(
            f"Error: {module_name}.{func_name} not found "
            f"(parser list out of sync with implementation?)",
            file=sys.stderr,
        )
        sys.exit(3)

    stdin_data = sys.stdin.read()
    if not stdin_data.strip():
        print("Error: no input on stdin", file=sys.stderr)
        sys.exit(1)

    try:
        result = parse_fn(stdin_data)
    except Exception as exc:  # parsers raise on malformed/oversized input
        print(f"Error: {func_name} failed: {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        print(json.dumps(result, cls=_Encoder, indent=2))
    except TypeError as exc:
        print(f"Error: result is not JSON-serialisable: {exc}", file=sys.stderr)
        sys.exit(4)
