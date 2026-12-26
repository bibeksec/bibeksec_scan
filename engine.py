from pathlib import Path

from ..rules import RULES
from ..scanners import terraform
from .models import SEVERITIES, Finding


def evaluate(resources):
    findings = [
        Finding(rule.id, rule.title, rule.severity, confidence, r.address,
                r.file, r.line, evidence, rule.remediation)
        for r in resources for rule in RULES
        for evidence, confidence in rule.check(r)
    ]
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line, f.rule_id))
    return findings


def scan(target: str):
    """Return (findings, errors, number_of_files)."""
    root = Path(target)
    files = terraform.find_files(root)
    findings, errors = [], []
    for path in files:
        display = path.as_posix()
        try:
            findings += evaluate(terraform.load(path, display))
        except Exception as exc:  # one bad file must not hide results from the others
            errors.append(f"{display}: {type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''}")
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line, f.rule_id))
    return findings, errors, len(files)
