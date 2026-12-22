"""What can this code do? Every capability has a pattern per language."""

from __future__ import annotations

import math
import re
from collections import Counter

CODE = {".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".py": "py", ".pyw": "py", ".pth": "py",
        ".sh": "sh", ".bash": "sh", ".ps1": "sh", ".bat": "sh", ".cmd": "sh"}
BINARY = {".exe", ".dll", ".so", ".dylib", ".node", ".pyd", ".wasm", ".bin", ".jar"}

# capability: (points when it is new, description, js pattern, py pattern, pattern for every language)
CAPS = {
    "process": (20, "starts other programs",
                r"child_process|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\bBun\.spawn", r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*)\b|\bpty\.spawn", None),
    "network": (12, "uses the network",
                r"\bfetch\s*\(|require\(['\"](?:node:)?(?:https?|net|dgram|dns|tls)['\"]\)|from\s+['\"](?:node:)?(?:https?|net|dgram|dns)['\"]|XMLHttpRequest|\bWebSocket\b|\baxios\b",
                r"\b(?:requests|urllib|httpx|aiohttp|socket|http\.client|ftplib|smtplib)\b", r"\b(?:curl|wget|Invoke-WebRequest|irm|iwr)\s"),
    "eval": (20, "runs text as code", r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:run\w+|compileFunction|Script)|\bFunction\s*\(\s*['\"]return",
             r"(?<![\w.])(?:exec|eval)\s*\(|\bmarshal\.loads|__import__\s*\(\s*(?!['\"])", None),
    "env": (8, "reads environment variables", r"process\.env\b", r"\bos\.(?:environ|getenv)\b", None),
    "all-env": (25, "collects all environment variables, where CI keeps its keys",
                r"JSON\.stringify\(\s*process\.env\s*[,)]|Object\.(?:keys|entries|assign|values)\([^)]*process\.env\s*\)|\.\.\.process\.env\b",
                r"\bdict\(\s*os\.environ\s*\)|json\.dumps\([^)]*os\.environ|os\.environ\.(?:items|copy)\(\)", r"\benv\s*\|\s*(?:curl|base64)"),
    "secrets": (45, "looks at places where keys and passwords are stored", None, None,
                r"\.npmrc|\.pypirc|\.aws[/\\]+credentials|\.ssh[/\\]+(?:id_|known|config)|\.git-credentials|\.docker[/\\]+config\.json|\.kube[/\\]+config|\bid_(?:rsa|ed25519)\b|"
                r"Login Data|\.config[/\\]+(?:gcloud|gh)|NPM_TOKEN|GITHUB_TOKEN|AWS_SECRET|wallet\.dat|\.claude\.json|mcp\.json"),
    "exfil": (40, "talks to a service that is often used to send stolen data", None, None,
              r"hooks\.slack\.com|api\.telegram\.org|discord(?:app)?\.com/api/webhooks|webhook\.site|pastebin\.com|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|"
              r"transfer\.sh|oast\.(?:fun|live|pro|site)|burpcollaborator|interactsh"),
    "blockchain": (35, "asks a blockchain, a way to hide the address of a server", None, None,
                   r"\beth_call\b|sepolia|bsc-dataseed|mainnet\.infura|polygon-rpc|\bethers\.(?:Contract|JsonRpcProvider|providers)"),
    "metadata": (45, "asks the cloud metadata service for credentials", None, None, r"169\.254\.169\.254|metadata\.google\.internal"),
    "publish": (45, "publishes packages or pushes to git", None, None, r"\bnpm\s+publish\b|\btwine\s+upload\b|\bgit\s+push\b|registry\.npmjs\.org/-/(?:npm|user)|trufflehog"),
    "persist": (35, "installs itself to start again or changes CI and AI tool settings", None, None,
                r"\.github[/\\]+workflows|crontab|LaunchAgents|CurrentVersion\\\\?Run\b|\.bashrc|\.zshrc|\.vscode[/\\]+tasks\.json|\.cursor[/\\]|\.claude[/\\]|systemctl\s+(?:--user\s+)?enable"),
    "detached": (25, "starts a process that goes on alone in the background", r"detached\s*:\s*(?:true|!0)", r"start_new_session\s*=\s*True|DETACHED_PROCESS|creationflags", r"\bnohup\b"),
    "decode": (12, "decodes hidden text", r"\batob\s*\(|Buffer\.from\([^)]{0,200}['\"](?:base64|hex)['\"]|fromCharCode", r"\bb(?:ase)?64\.?b?(?:64|32|85)?decode|bytes\.fromhex|codecs\.decode|zlib\.decompress", r"base64\s+(?:-d|--decode)"),
}
CAPS = {k: (p, t, *[re.compile(x, re.I if x is any_ else 0) if x else None for x in (js, py, any_)]) for k, (p, t, js, py, any_) in CAPS.items()}

HOST = re.compile(r"""https?://([\w-]+(?:\.[\w-]+)+)(?::\d+)?""", re.I)
IP = re.compile(r"https?://((?:\d{1,3}\.){3}\d{1,3})")
BLOB = re.compile(r"""[A-Za-z0-9+/=_-]{400,}|(?:\\x[0-9a-f]{2}){80,}|(?:0x[0-9a-f]{2}\s*,\s*){100,}""", re.I)
HEX_NAMES = re.compile(r"\b_0x[0-9a-f]{3,6}\b")


def language(name: str) -> str | None:
    dot = name.rfind(".")
    ext = name[dot:].lower() if dot >= 0 else ""
    if ext == ".ts" and name.endswith(".d.ts"):
        return None
    return CODE.get(ext)


def strip_comments(text: str, lang: str) -> str:
    """A URL in a comment does nothing. Only whole comment lines go, the rest could be a trick."""
    start = ("//", "*", "/*") if lang == "js" else ("#",)
    return "\n".join("" if line.lstrip().startswith(start) and not line.startswith("#!") else line for line in text.split("\n"))


def capabilities(text: str, lang: str) -> dict[str, int]:
    """{capability: number of the first line}"""
    out = {}
    for name, (_, _, js, py, any_) in CAPS.items():
        hits = [m.start() for rx in ((js if lang == "js" else py if lang == "py" else None), any_) if rx for m in [rx.search(text)] if m]
        if hits:
            out[name] = text.count("\n", 0, min(hits)) + 1
    return out


def entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


def obfuscated(text: str) -> str:
    """The reason, or nothing. Minified code is normal, so long lines alone are no reason."""
    names = len(set(HEX_NAMES.findall(text)))
    if names >= 15:
        return f"{names} names like _0x3f2a"
    m = BLOB.search(text)
    if m and entropy(m[0][:4000]) > 4.2 and "sourceMappingURL" not in text[max(0, m.start() - 80):m.start()]:
        return f"a block of {len(m[0]):,} encoded characters"
    # code after a few hundred spaces is outside of the editor window
    m = re.search(r"\S[ \t]{200,}\S", text)
    return "code pushed far to the right with spaces" if m else ""


def hosts(text: str) -> set[str]:
    return {h.lower() for h in HOST.findall(text)}
