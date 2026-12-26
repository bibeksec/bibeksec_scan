import argparse
import sys
from pathlib import Path

from . import __version__
from .core.engine import evaluate, scan
from .core.models import SEVERITIES
from .reporters import FORMATS


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="bibeksec-scan", description="Scan Terraform or AWS for AWS security problems.",
        epilog="Exit codes: 0 clean, 1 findings at or above --fail-on, 2 scan error.")
    parser.add_argument("path", nargs="?", help="a .tf file or a directory")
    parser.add_argument("--aws", action="store_true", help="scan a live AWS account (read-only)")
    parser.add_argument("--region", help="AWS region (default: your configured one)")
    parser.add_argument("--inventory", action="store_true", help="list discovered AWS assets")
    parser.add_argument("--save", metavar="DB", help="save results to a SQLite file")
    parser.add_argument("--serve", metavar="DB", help="open the dashboard on localhost:8000")
    parser.add_argument("-f", "--format", choices=FORMATS, default="text")
    parser.add_argument("-o", "--output", help="write the report to this file")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="low")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.serve:
        from .web import serve
        serve(args.serve)
        return 0
    if args.aws == bool(args.path):
        parser.error("give either a path or --aws")

    if args.aws:
        from .scanners.aws import collect
        resources, errors = collect(args.region)
        if args.inventory:
            for r in resources:
                print(f"{r.file}  {r.address}", file=sys.stderr)
        findings, files = evaluate(resources), 0
    else:
        findings, errors, files = scan(args.path)
        if not files:
            print(f"error: no .tf files found at {args.path}", file=sys.stderr)
            return 2
    if args.save:
        from .store import save
        save(args.save, findings, errors, files)

    report = FORMATS[args.format](findings, errors, files)
    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)

    if errors:
        return 2
    if args.fail_on != "never":
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
