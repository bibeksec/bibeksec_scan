import json
from html import escape
from dataclasses import asdict
from urllib.parse import quote

from .. import __version__
from ..rules import RULES

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def to_text(findings, errors, files):
    out = []
    for f in findings:
        out.append(f"[{f.severity.upper()}] {f.rule_id} {f.title}\n"
                   f"  {f.file}:{f.line}  {f.resource}\n"
                   f"  Evidence:   {f.evidence} (confidence: {f.confidence})\n"
                   f"  Fix:        {f.remediation}\n")
    out.append(f"{len(findings)} finding(s), {len(errors)} error(s), {files} file(s) scanned")
    return "\n".join(out)


def to_json(findings, errors, files):
    return json.dumps({"files_scanned": files, "errors": errors,
                       "findings": [asdict(f) for f in findings]}, indent=2)


def to_sarif(findings, errors, files):
    rules = [{"id": r.id, "shortDescription": {"text": r.title},
              "help": {"text": r.remediation}} for r in RULES]
    results = [{
        "ruleId": f.rule_id,
        "level": LEVELS[f.severity],
        "message": {"text": f"{f.resource}: {f.evidence}. {f.remediation}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": quote(f.file)},
            "region": {"startLine": max(1, f.line)}}}],
    } for f in findings]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "bibeksec-scan", "version": __version__, "rules": rules}},
            "invocations": [{
                "executionSuccessful": not errors,
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": e}} for e in errors]}],
            "results": results,
        }],
    }, indent=2)


def to_html(findings, errors, files, nav=""):
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in (
            f.severity, f.rule_id, f.title, f.resource, f"{f.file}:{f.line}",
            f.evidence, f.confidence, f.remediation)) + "</tr>"
        for f in findings)
    counts = " · ".join(
        f"{s}: {sum(f.severity == s for f in findings)}"
        for s in ("critical", "high", "medium", "low"))
    problems = "".join(f"<li>{escape(e)}</li>" for e in errors)
    head = "".join(f"<th>{h}</th>" for h in (
        "Severity", "Rule", "Title", "Resource", "Location", "Evidence", "Confidence", "Fix"))
    return ('<!doctype html><meta charset="utf-8"><title>BibekSec report</title>'
            "<style>:root{color-scheme:light dark}body{font-family:system-ui;margin:2rem}"
            "div{overflow-x:auto}table{border-collapse:collapse}"
            "td,th{border:1px solid #8886;padding:.4rem;text-align:left}</style>"
            f"<h1>BibekSec scan report</h1>{nav}<p>{counts}</p><ul>{problems}</ul>"
            f"<div><table><tr>{head}</tr>{rows}</table></div>")


FORMATS = {"html": to_html, "text": to_text, "json": to_json, "sarif": to_sarif}
