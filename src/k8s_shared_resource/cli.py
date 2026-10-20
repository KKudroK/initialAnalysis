"""CLI for evidence already collected by KernelDump and PodDump."""

import argparse
import sys
from pathlib import Path

from .pipeline import analyze


def main():
    parser = argparse.ArgumentParser(
        description="Offline Kubernetes shared-resource evidence"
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
    peers = {p["pod_uid"] for r in report["resources"] for p in r["peer_candidates"]}
    print(f"{len(report['resources'])} resources, {len(peers)} peer Pod candidates")
    print(f"Reports: {args.output}/report.json, {args.output}/triage.json")
    issues = report["kernel"].get("issues", [])
    if issues:
        print(f"{len(issues)} kernel limitations; see report.json", file=sys.stderr)
    # A useful User-only report is still published, but kernel failure is explicit to automation.
    return (
        2
        if any(
            i["code"] in {"kernel_unavailable", "target_pod_not_observed"}
            for i in issues
        )
        else 0
    )


if __name__ == "__main__":
    raise SystemExit(main())
