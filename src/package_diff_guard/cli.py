from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .diff import compare, score, verdict
from .package import PackageError, load
from .term import paint

TEXT = {"stop": "STOP    do not install this version before somebody has read the code", "review": "REVIEW  look at these changes before you update",
        "ok": "OK      no new risky behavior found"}


def _ui(argv: list[str]) -> int:
    from .dashboard import APP, ACTIONS
    from .webapp import serve
    p = argparse.ArgumentParser(prog="package-diff-guard ui", description="Opens the dashboard in the browser.")
    p.add_argument("--port", type=int, default=0, help="default: a free one")
    p.add_argument("--no-browser", action="store_true", help="only print the address")
    a = p.parse_args(argv)
    return serve(APP, ACTIONS, a.port, not a.no_browser)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["ui"]:
        return _ui(argv[1:])
    p = argparse.ArgumentParser(prog="package-diff-guard", description="Shows what a new version of a package can do that the old one could not.",
                                epilog="A package is a file (.tgz, .whl, .tar.gz), a folder, npm:name@1.2.3 or pypi:name==1.2.3. 'package-diff-guard ui' opens the dashboard in the browser.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=["review", "stop"], default="stop", help="exit code 1 from this verdict on (default stop)")
    p.add_argument("--all", action="store_true", help="show changes of low importance too")
    a = p.parse_args(argv)
    try:
        old, new = load(a.old), load(a.new)
    except (PackageError, OSError, KeyError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if old.kind != new.kind:
        print(f"error: {old.label} is a {old.kind} package and {new.label} a {new.kind} package", file=sys.stderr)
        return 2
    changes = compare(old, new)
    points = score(changes)
    v = verdict(points)
    if a.json:
        print(json.dumps({"old": old.label, "new": new.label, "verdict": v, "score": points, "changes": [{**c.__dict__, "level": c.level} for c in changes]}, indent=2, ensure_ascii=False))
    else:
        clean = lambda s: "".join(c if c.isprintable() else "?" for c in s)
        print(paint(f"{clean(old.label)} -> {clean(new.label)}\n{TEXT[v]}  ({points}/100)\n"))
        shown = [c for c in changes if a.all or c.level != "low"]
        for c in shown:
            where = clean(c.file) + (f":{c.line}" if c.line else "")
            print(paint(f"  {c.level.upper():6} {clean(c.text)}" + (f"\n         {where}" if where else "")))
        if len(changes) > len(shown):
            print(f"  {len(changes) - len(shown)} small changes, see them with --all")
    return 1 if v == "stop" or v == a.fail_on else 0
