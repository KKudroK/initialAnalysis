"""CLI for collected kernel memory and PodDump core sets."""

import argparse
import sys
from pathlib import Path

from .pipeline import analyze


def main():
    parser = argparse.ArgumentParser(
        description="Offline application/runtime reference candidates from collected memory"
    )
    parser.add_argument("--kernel-dump", required=True, type=Path)
    parser.add_argument("--poddump-manifest", required=True, type=Path)
    parser.add_argument(
        "--output", required=True, type=Path, help="new output directory"
    )
    args = parser.parse_args()
    try:
        report = analyze(args.kernel_dump, args.poddump_manifest, args.output)
    except Exception as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 1
    count = sum(len(p.get("references", [])) for p in report.get("processes", []))
    print(f"{len(report.get('processes', []))} processes, {count} reference candidates")
    print(f"Reports: {args.output}/report.json, {args.output}/triage.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
