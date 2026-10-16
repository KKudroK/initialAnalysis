"""Command-line entry point for offline kernel and PodDump user-memory analysis."""

import argparse
import math
import sys
from pathlib import Path

from . import __version__
from .io import AnalysisError
from .pipeline import analyze


def positive_seconds(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("timeout must be a positive finite number")
    return number


def positive_integer(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("limit must be positive")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Offline Kubernetes network analysis from Linux kernel dumps "
            "and PodDump user-memory ELF cores"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Combined kernel + PodDump analysis:\n"
            "  k8s-net-analyze --kernel-dump /evidence/node.lime \\\n"
            "    --poddump-manifest /evidence/pod-a/manifest.json \\\n"
            "    --output results/combined-001\n\n"
            "Keep each manifest beside its listed Core files. Repeat --poddump-manifest\n"
            "for multiple Pods. Kernel-only and user-only analysis are also supported."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--kernel-dump", type=Path, help="LiME, raw, or kernel ELF")
    parser.add_argument(
        "--user-core",
        type=Path,
        action="append",
        default=[],
        help="user-memory ELF Core path; repeat for multiple processes",
    )
    parser.add_argument(
        "--poddump-manifest",
        type=Path,
        action="append",
        default=[],
        help="PodDump schema-2 manifest; reads listed Core files; repeat for multiple Pods",
    )
    parser.add_argument(
        "--user-max-bytes",
        type=positive_integer,
        default=1024**3,
        help="maximum captured bytes to scan per user core (default: 1 GiB)",
    )
    parser.add_argument(
        "--user-max-findings",
        type=positive_integer,
        default=10000,
        help="maximum network string candidates per core",
    )
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    parser.add_argument("--k8s-context", type=Path, help="optional Kubernetes Pod/PodList JSON")
    parser.add_argument("--symbol-timeout", type=positive_seconds, default=600)
    parser.add_argument("--backend-timeout", type=positive_seconds, default=900)
    parser.add_argument("--limit", type=positive_integer, default=100000, help="traversal budget")
    parser.add_argument("--interfaces", action="store_true", help="add container netns interfaces")
    parser.add_argument("--conntrack", action="store_true", help="add container netns conntrack")
    parser.add_argument("--scan-tasks", action="store_true", help="also scan for unlinked tasks")
    args = parser.parse_args(argv)
    if not (args.kernel_dump or args.user_core or args.poddump_manifest):
        parser.error("provide --kernel-dump, --user-core, or --poddump-manifest")
    try:
        report, code = analyze(
            args.kernel_dump,
            args.output,
            context_path=args.k8s_context,
            symbol_timeout=args.symbol_timeout,
            backend_timeout=args.backend_timeout,
            interfaces=args.interfaces,
            conntrack=args.conntrack,
            scan_tasks=args.scan_tasks,
            limit=args.limit,
            user_cores=args.user_core,
            poddump_manifests=args.poddump_manifest,
            user_max_bytes=args.user_max_bytes,
            user_max_findings=args.user_max_findings,
            progress=lambda message: print(message, file=sys.stderr),
        )
    except (AnalysisError, OSError) as exc:
        print(f"분석 시작 실패: {exc}", file=sys.stderr)
        return 1
    print(f"{report['status']}: {args.output.resolve() / 'report.json'}")
    for error in report["errors"][:3]:
        print(
            f"  {error.get('stage')}: {error.get('message', error.get('detail', ''))}",
            file=sys.stderr,
        )
    return code
