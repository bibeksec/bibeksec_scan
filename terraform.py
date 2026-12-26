"""Load Terraform files into Resource objects (python-hcl2 8.x)."""
import re
from pathlib import Path

import hcl2

from ..core.models import Resource

SKIP_DIRS = {".terraform", ".git", ".venv"}


def clean(value):
    """Strip the quotes and parser metadata that python-hcl2 keeps."""
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items() if not k.startswith("__")}
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, str) and len(value) > 1 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def find_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".tf" else []
    return sorted(
        p for p in target.rglob("*.tf")
        if p.is_file() and not SKIP_DIRS & set(p.relative_to(target).parts)
    )


def line_of(text: str, kind: str, rtype: str, name: str) -> int:
    pattern = rf'^\s*{kind}\s+"?{re.escape(rtype)}"?\s+"?{re.escape(name)}"?(?=\s|\{{)'
    match = re.search(pattern, text, re.MULTILINE)
    if not match:
        return 1
    start = match.start() + len(match.group()) - len(match.group().lstrip())
    return text.count("\n", 0, start) + 1


def load(path: Path, display: str) -> list[Resource]:
    text = path.read_text(encoding="utf-8")
    tree = clean(hcl2.loads(text))
    resources = []
    for kind in ("resource", "data"):
        for block in tree.get(kind, []):
            for rtype, named in block.items():
                for name, body in named.items():
                    line = line_of(text, kind, rtype, name)
                    resources.append(Resource(rtype, name, body, display, line, kind))
    return resources
