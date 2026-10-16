"""Command-line entry point for offline kernel and PodDump user-memory analysis."""

import argparse
import sys
from pathlib import Path

from .io import AnalysisError
from .pipeline import analyze


class SinglePath(argparse.Action):
    """Reject duplicate paths rather than silently discard an earlier input."""

    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} must be specified exactly once")
        setattr(namespace, self.dest, value)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Offline Kubernetes network analysis from Linux kernel dumps "
            "and PodDump user-memory ELF cores"
        ),
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Combined kernel + PodDump analysis:\n"
            "  k8s-net-analyze --kernel-dump /evidence/node.lime \\\n"
            "    --poddump-manifest /evidence/pod-a/manifest.json \\\n"
            "    --output results/combined-001\n\n"
            "All three paths are required. Keep the PodDump manifest beside its\n"
            "listed Core files; every listed file is included in the analysis."
        ),
    )
    parser.add_argument(
        "--kernel-dump",
        type=Path,
        action=SinglePath,
        required=True,
        help="Linux x86-64 kernel dump: LiME, raw, or kernel ELF",
    )
    parser.add_argument(
        "--poddump-manifest",
        type=Path,
        action=SinglePath,
        required=True,
        help="PodDump schema-2 manifest.json; reads all listed Core files",
    )
    parser.add_argument(
        "--output", type=Path, action=SinglePath, required=True, help="new output directory"
    )
    args = parser.parse_args(argv)
    try:
        report, code = analyze(
            args.kernel_dump,
            args.output,
            poddump_manifests=[args.poddump_manifest],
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
