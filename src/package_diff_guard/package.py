"""Reads npm (.tgz) and Python (.whl, .tar.gz, .zip) packages or a folder. Nothing is unpacked to disk or run."""

from __future__ import annotations

import io
import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE = 5_000_000
MAX_TOTAL = 200_000_000      # an archive of a few KB can hold terabytes
MAX_FILES = 50_000


class PackageError(Exception):
    pass


@dataclass
class Package:
    label: str
    files: dict[str, bytes] = field(default_factory=dict)
    too_big: list[str] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return "npm" if "package.json" in self.files else "python"

    def text(self, name: str) -> str:
        return self.files.get(name, b"").decode("utf-8", "replace")

    def manifest(self) -> dict:
        try:
            data = json.loads(self.text("package.json"))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}


def _add(pkg: Package, name: str, size: int, read) -> None:
    name = name.replace("\\", "/").lstrip("./")
    if len(pkg.files) >= MAX_FILES or sum(map(len, pkg.files.values())) + min(size, MAX_FILE) > MAX_TOTAL:
        raise PackageError(f"{pkg.label} is too large, this can be an archive bomb")
    if size > MAX_FILE:
        pkg.too_big.append(name)
        return
    pkg.files[name] = read()


def from_bytes(data: bytes, label: str) -> Package:
    pkg = Package(label)
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    if not i.is_dir():
                        # the size in the header can be a lie, so read at most one byte more than allowed
                        def read(i=i):
                            with z.open(i) as f:
                                body = f.read(MAX_FILE + 1)
                            if len(body) > MAX_FILE:
                                raise PackageError(f"{label}: {i.filename} is larger than it says")
                            return body
                        _add(pkg, i.filename, i.file_size, read)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|*") as t:
                for m in t:
                    if m.isfile():
                        _add(pkg, m.name, m.size, lambda: t.extractfile(m).read())
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError, RuntimeError) as e:
        raise PackageError(f"{label} is not a readable package: {e}")
    if not pkg.files:
        raise PackageError(f"{label} is empty")
    # npm puts all files into "package/", Python sdists into "name-1.0/"
    tops = {n.split("/", 1)[0] for n in pkg.files}
    if len(tops) == 1 and all("/" in n for n in pkg.files) and not label.endswith(".whl"):
        pkg.files = {n.split("/", 1)[1]: b for n, b in pkg.files.items()}
        pkg.too_big = [n.split("/", 1)[-1] for n in pkg.too_big]
    # folders like "name-1.2.dist-info" have the version in the name and would always differ
    pkg.files = {re.sub(r"^[^/]+\.(dist-info|egg-info|data)/", r"\1/", n): b for n, b in pkg.files.items()}
    return pkg


def from_folder(path: Path) -> Package:
    pkg = Package(str(path))
    for f in sorted(path.rglob("*")):
        rel = f.relative_to(path)
        if f.is_file() and not f.is_symlink() and not {".git", "node_modules", "__pycache__"} & set(rel.parts):
            _add(pkg, rel.as_posix(), f.stat().st_size, f.read_bytes)
    return pkg


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "package-diff-guard/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read(MAX_TOTAL + 1)
    except urllib.error.HTTPError as e:
        raise PackageError(f"{url}: HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise PackageError(f"{url}: {getattr(e, 'reason', e)}")
    if len(data) > MAX_TOTAL:
        raise PackageError(f"{url} is too large")
    return data


SPEC = re.compile(r"(npm|pypi):((?:@[\w.-]+/)?[\w.-]+?)(?:@|==)([\w.+!-]+)")


def from_registry(spec: str) -> Package:
    m = SPEC.fullmatch(spec)
    if not m:
        raise PackageError(f"'{spec}' is no file and no name like npm:left-pad@1.3.0 or pypi:requests==2.32.3")
    kind, name, version = m.groups()
    quote = lambda s: urllib.parse.quote(s, safe="@")
    if kind == "npm":
        info = json.loads(_get(f"https://registry.npmjs.org/{quote(name)}/{quote(version)}"))
        url = info["dist"]["tarball"]
    else:
        info = json.loads(_get(f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json"))
        # the sdist has setup.py, which is where code can run during the installation
        urls = sorted(info["urls"], key=lambda u: u["packagetype"] != "sdist")
        if not urls:
            raise PackageError(f"{spec} has no files")
        url = urls[0]["url"]
    pkg = from_bytes(_get(url), url.rsplit("/", 1)[-1])
    pkg.label = spec
    return pkg


def load(source: str) -> Package:
    p = Path(source)
    if p.is_dir():
        return from_folder(p)
    if p.is_file():
        return from_bytes(p.read_bytes(), p.name)
    return from_registry(source)
