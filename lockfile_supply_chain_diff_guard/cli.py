"""CLI entrypoint for lockfile-supply-chain-diff-guard."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import LockfileAuditError, audit_lockfile_diff


def _demo_diff_pair():
    before = "requests==2.31.0\nurllib3==2.0.7\n"
    after = "requests==2.32.0\nurllib3==2.0.7\nreqeusts==2.31.0\n--extra-index-url http://198.51.100.10/simple\nevilpkg>=1.0\n"
    return "requirements.txt", before, after


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lockfile-supply-chain-diff-guard",
        description="Audit package-lock.json, poetry.lock, and requirements.txt diffs for supply-chain risks.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in typosquat & registry hijack demo")
    parser.add_argument("--input", type=str, help="Path to JSON payload with filename, before, and after")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        fname, before, after = _demo_diff_pair()
        report = audit_lockfile_diff(fname, before, after)
        if args.json:
            print(json.dumps({"demo": True, "report": report.to_dict()}, indent=2))
        else:
            print(
                f"demo safe={report.safe} added={list(report.added_packages)} "
                f"findings={len(report.findings)}"
            )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not {"filename", "before", "after"} <= set(payload):
            raise LockfileAuditError("JSON input must contain 'filename', 'before', and 'after'")
        report = audit_lockfile_diff(
            str(payload["filename"]),
            str(payload["before"]),
            str(payload["after"]),
        )
    except (OSError, json.JSONDecodeError, LockfileAuditError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"safe={report.safe} type={report.lockfile_type} findings={len(report.findings)}")
    return 0 if report.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())
