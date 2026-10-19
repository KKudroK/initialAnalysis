"""Generate one dump-specific ISF with Pakunoda, then validate its actual document."""

import base64
import binascii
import json
import os
import subprocess
import sys
from importlib import resources
from pathlib import Path

import jsonschema

from .io import AnalysisError, sha256


def validate_document(document: dict) -> dict:
    for section in ("metadata", "base_types", "user_types", "enums", "symbols"):
        if not isinstance(document, dict) or not isinstance(
            document.get(section), dict
        ):
            raise AnalysisError(
                "symbols", "invalid_isf_schema", f"{section} must be an object"
            )
    if document.get("metadata", {}).get("format") != "6.2.0":
        raise AnalysisError(
            "symbols", "unsupported_isf_format", "Expected ISF format 6.2.0"
        )
    schema = json.loads(
        resources.files("volatility3").joinpath("schemas/schema-6.2.0.json").read_text()
    )
    # The published schema uses a draftless $schema URI. Its keywords are Draft 7 compatible.
    validator = jsonschema.Draft7Validator(schema)
    error = next(validator.iter_errors(document), None)
    if error:
        raise AnalysisError("symbols", "invalid_isf_schema", error.message)
    provenance = document["metadata"].get("producer", {}).get("pakunoda", {})
    if not isinstance(provenance, dict):
        raise AnalysisError(
            "symbols", "invalid_provenance", "Pakunoda provenance must be an object"
        )
    if provenance.get("donor_profile") or provenance.get("profile_mode") == "selected":
        raise AnalysisError(
            "symbols", "donor_disallowed", "Borrowed donor layouts are not accepted"
        )
    banner = document.get("symbols", {}).get("linux_banner", {}).get("constant_data")
    if not banner:
        raise AnalysisError(
            "symbols", "missing_banner", "ISF has no linux_banner constant_data"
        )
    try:
        decoded = base64.b64decode(banner, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise AnalysisError(
            "symbols", "invalid_banner", "Banner is not valid base64"
        ) from exc
    if not decoded.startswith(b"Linux version "):
        raise AnalysisError(
            "symbols", "invalid_banner", "Expected a Linux kernel banner"
        )
    return {
        "schema": "6.2.0",
        "schema_valid": True,
        "provenance": provenance,
        "reuse_scope": "this_dump_only",
    }


def generate_symbols(dump: Path, output: Path, timeout: float) -> dict:
    directory = output / "symbols" / "linux"
    directory.mkdir(parents=True)
    isf = directory / "kernel.json"
    stdout_path = output / "pakunoda.json"
    stderr_path = output / "pakunoda.log"
    command = [
        sys.executable,
        "-m",
        "pakunoda",
        "extract",
        str(dump),
        "--offline",
        "--no-donor",
        "--json",
        "--timeout",
        str(max(1, timeout - 5)),
        "-o",
        str(isf),
    ]
    env = dict(os.environ, PAKUNODA_CACHE_DIR=str(output / "cache" / "pakunoda"))
    env["XDG_CACHE_HOME"] = str(output / "cache")
    try:
        with stdout_path.open("x") as stdout, stderr_path.open("x") as stderr:
            completed = subprocess.run(
                command,
                stdout=stdout,
                stderr=stderr,
                env=env,
                timeout=timeout,
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        raise AnalysisError(
            "symbols", "timeout", f"Pakunoda exceeded {timeout:g}s"
        ) from exc
    if completed.returncode != 0:
        detail = "see pakunoda.json and pakunoda.log"
        try:
            failed = json.loads(stdout_path.read_text())
            if isinstance(failed, dict) and failed.get("errors"):
                detail = "; ".join(str(item) for item in failed["errors"])
        except (OSError, ValueError):
            pass
        raise AnalysisError(
            "symbols",
            "pakunoda_failed",
            f"Pakunoda exited {completed.returncode}; {detail}",
        )
    try:
        extraction = json.loads(stdout_path.read_text())
        document = json.loads(isf.read_text())
    except (ValueError, OSError) as exc:
        raise AnalysisError("symbols", "missing_or_invalid_output", str(exc)) from exc
    if not isinstance(extraction, dict):
        raise AnalysisError(
            "symbols", "invalid_extraction_report", "Expected a JSON object"
        )
    if extraction.get("success") is not True:
        raise AnalysisError(
            "symbols", "unloadable_isf", extraction.get("unusable_reason", "")
        )
    if extraction.get("architecture") != "x86_64":
        raise AnalysisError(
            "symbols", "unsupported_architecture", "This release supports x86_64"
        )
    validation = validate_document(document)
    return {
        "path": str(isf),
        "sha256": sha256(isf),
        "generator": "pakunoda",
        "architecture": extraction["architecture"],
        "kernel_version": extraction.get("kernel_version"),
        "warnings": extraction.get("warnings", []),
        "plugin_readiness": extraction.get("plugin_readiness", []),
        "generation_metadata": extraction.get("metadata", {}),
        **validation,
    }
