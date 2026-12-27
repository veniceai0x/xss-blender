from __future__ import annotations

import argparse

from .core import run_scan, write_reports
from .scope import ScopeError


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan a loopback-only XSS training lab")
    parser.add_argument("--target", default="http://127.0.0.1:8000")
    parser.add_argument("--output", default="reports")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args()
    try:
        results = run_scan(args.target)
    except (ScopeError, RuntimeError) as error:
        parser.exit(2, f"error: {error}\n")
    json_path, markdown_path = write_reports(results, args.target, args.output)
    findings = sum(result.replayed and result.status in {"vulnerable", "control_failed"} for result in results)
    print(f"Scan complete: {findings} proven finding(s)")
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {markdown_path}")
    if args.fail_on_findings and findings:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
