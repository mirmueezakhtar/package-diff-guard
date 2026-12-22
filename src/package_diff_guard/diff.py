"""Compares two versions and reports only what is new."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .package import Package
from .scan import BINARY, CAPS, IP, capabilities, hosts, language, obfuscated, strip_comments

HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preuninstall", "postuninstall")
TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|examples?|docs?|benchmarks?)/|\.(?:test|spec)\.\w+$|(?:^|/)test_[^/]+\.py$")


@dataclass
class Change:
    points: int
    id: str
    text: str
    file: str = ""
    line: int = 0

    @property
    def level(self) -> str:
        return "high" if self.points >= 40 else "medium" if self.points >= 15 else "low"


# bundlers put a hash into the name: dist/dep-C6qYk3zB.js
HASH = re.compile(r"[-.](?=[\w-]*[A-Z0-9])[\w-]{8}(?=\.\w+$)")
LOCAL = re.compile(r"127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.")
STEAL, WAY_OUT = {"secrets", "all-env", "metadata"}, {"network", "exfil", "blockchain", "publish"}


def _profile(pkg: Package) -> tuple[dict[str, dict[str, int]], set[str]]:
    caps, found = {}, set()
    for name in pkg.files:
        lang = language(name)
        if lang:
            text = strip_comments(pkg.text(name), lang)
            caps[name] = capabilities(text, lang)
            if not TESTS.search(name):
                found |= hosts(text)
    return caps, found


def compare(old: Package, new: Package) -> list[Change]:
    out: list[Change] = []
    old_caps, old_hosts = _profile(old)
    new_caps, new_hosts = _profile(new)
    had = {c for v in old_caps.values() for c in v}
    ran_before = _install_files(old)
    same_name: dict[str, set[str]] = {}
    for name, caps in old_caps.items():
        same_name.setdefault(HASH.sub("", name), set()).update(caps)
    pair_before = any(STEAL & set(v) and WAY_OUT & set(v) for v in old_caps.values())
    hard_before = any(obfuscated(old.text(n)) for n in old_caps)
    runs = _install_files(new)

    _manifest(old, new, out)

    for name, caps in new_caps.items():
        if old.files.get(name) == new.files[name]:
            continue
        before = old_caps.get(name) or same_name.get(HASH.sub("", name), set())
        fresh = {c for c in caps if c not in before}
        test = bool(TESTS.search(name))
        for c in sorted(fresh):
            points, text = CAPS[c][0], CAPS[c][1]
            if c in had:
                points //= 3       # the package could do this already, only in another file
            if test:
                points //= 4
            if name in runs:
                points = int(points * 1.5)
            out.append(Change(points, c, ("now " if name in old.files else "new file, ") + text, name, caps[c]))
        # a new way out together with something worth stealing is the pattern of nearly every attack
        steal, out_way = STEAL & set(caps), WAY_OUT & set(caps)
        if steal and out_way and (steal | out_way) & fresh and not test:
            out.append(Change(20 if pair_before else 50, "steal-and-send", f"reads {' and '.join(sorted(steal))} and can send it away ({', '.join(sorted(out_way))})", name))
        why = obfuscated(new.text(name))
        if why and not obfuscated(old.text(name)):
            out.append(Change(5 if test else 10 if hard_before else 35, "obfuscated", f"hard to read: {why}", name))
        if not test and {"process", "detached", "eval"} & fresh and (why or "decode" in fresh) and not hard_before:
            out.append(Change(40, "hidden-loader", "unpacks hidden text and starts something", name))
        if name in runs and name not in ran_before:
            out.append(Change(15, "install-code", "this file runs during the installation", name))

    for h in sorted(new_hosts - old_hosts):
        if LOCAL.match(h):
            continue
        ip = IP.match("https://" + h)
        out.append(Change(35 if ip else 5, "new-host", f"new address {h}" + (" (a number instead of a name)" if ip else "")))
    for name in sorted(set(new.files) - set(old.files)):
        body = new.files[name]
        ext = name[name.rfind("."):].lower()
        if ext in BINARY or body[:2] == b"MZ" or body[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
            out.append(Change(30, "binary", "new program file that nobody can read", name))
        if name.endswith(".pth"):
            out.append(Change(60, "pth", "Python runs this file at every start", name))
    for name in new.too_big:
        if name not in old.too_big:
            out.append(Change(20, "too-big", "new file above 5 MB, it was not checked", name))
    out.sort(key=lambda c: (-c.points, c.file, c.id))
    return [c for c in out if c.points > 0]


def _install_files(pkg: Package) -> set[str]:
    """Files that run when somebody installs the package."""
    if pkg.kind == "npm":
        scripts = pkg.manifest().get("scripts")
        text = " ".join(str(scripts.get(h, "")) for h in HOOKS) if isinstance(scripts, dict) else ""
        names = {w.strip("\"'").removeprefix("./") for w in text.split()}
        return {f for f in pkg.files if f in names or f.rsplit(".", 1)[0] in names}
    return {f for f in pkg.files if f in ("setup.py", "conftest.py")}


def _manifest(old: Package, new: Package, out: list[Change]) -> None:
    if new.kind != "npm":
        return
    a, b = old.manifest(), new.manifest()
    part = lambda m, k: m.get(k) if isinstance(m.get(k), dict) else {}
    for h in HOOKS:
        before, now = part(a, "scripts").get(h), part(b, "scripts").get(h)
        if now and now != before:
            # "prepare" only runs in the repo of the author or for git dependencies
            out.append(Change(15 if h.startswith("prep") and h != "preinstall" else 45, "install-script",
                              f"{'changed' if before else 'new'} {h} script: {str(now)[:120]}", "package.json"))
    if "binding.gyp" in new.files and "binding.gyp" not in old.files:
        out.append(Change(45, "install-script", "binding.gyp is new, npm runs it during the installation also without a script", "binding.gyp"))
    for kind in ("dependencies", "optionalDependencies"):
        for name, version in part(b, kind).items():
            if name not in part(a, kind):
                odd = re.match(r"(?:https?|git|github|file)[:+]|[\w-]+/[\w-]+", str(version))
                out.append(Change(40 if odd else 12, "dependency", f"new dependency {name} {version}" + (", not from the npm registry" if odd else ""), "package.json"))
    people = lambda m: {p.get("name", "") if isinstance(p, dict) else str(p) for p in (m.get("maintainers") or [])}
    if people(a) and people(b) - people(a):
        out.append(Change(10, "maintainer", "new maintainer: " + ", ".join(sorted(people(b) - people(a))), "package.json"))
    if a.get("repository") and a.get("repository") != b.get("repository"):
        out.append(Change(15, "repository", "the address of the source code changed", "package.json"))


def score(changes: list[Change]) -> int:
    """0 to 100. The worst finding counts fully, the others less and less."""
    total, weight = 0.0, 1.0
    for c in changes:
        total += c.points * weight
        weight *= 0.75
    return min(100, round(total))


def verdict(points: int) -> str:
    return "stop" if points >= 70 else "review" if points >= 25 else "ok"
