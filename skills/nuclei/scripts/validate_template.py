#!/usr/bin/env python3
"""Strictly validate Nuclei templates and workflows without scanning a target."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path


CAPABILITIES = (
    (re.compile(r"(?m)^headless\s*:"), "headless browser actions (runtime opt-in: -headless)"),
    (re.compile(r"(?m)^code\s*:"), "host code execution (signed template and runtime opt-in: -code)"),
    (
        re.compile(r"(?m)^javascript\s*:"),
        "JavaScript runtime modules (custom templates require signing on Nuclei v3.11+)",
    ),
    (re.compile(r"(?m)^file\s*:"), "local file reads (runtime opt-in: -file)"),
    (
        re.compile(r"(?m)^\s*fuzzing\s*:"),
        "DAST mutation (run with -dast; excluded safety tags may require an exact reviewed -it)",
    ),
    (re.compile(r"(?m)^\s*unsafe\s*:\s*true\s*(?:#.*)?$", re.I), "non-RFC raw HTTP"),
    (re.compile(r"(?m)^\s*race\s*:\s*true\s*(?:#.*)?$", re.I), "synchronized race requests"),
    (re.compile(r"(?m)^\s*pipeline\s*:\s*true\s*(?:#.*)?$", re.I), "HTTP pipelining"),
    (re.compile(r"(?m)^\s*self-contained\s*:\s*true\s*(?:#.*)?$", re.I), "self-contained execution (runtime opt-in: -esc)"),
    (re.compile(r"(?m)^\s*global-matchers\s*:\s*true\s*(?:#.*)?$", re.I), "global matchers (runtime opt-in: -egm)"),
    (re.compile(r"\{\{\s*interactsh-url\s*\}\}", re.I), "external OAST/Interactsh callbacks"),
)

DEPRECATED = (
    (re.compile(r"(?m)^requests\s*:"), "top-level 'requests' is deprecated; use 'http'"),
    (re.compile(r"(?m)^network\s*:"), "top-level 'network' is deprecated; use 'tcp'"),
)

WORKFLOW = re.compile(r"(?m)^workflows\s*:")
DIGEST = re.compile(r"(?m)^#\s*digest\s*:")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
NUCLEI_VERSION = re.compile(r"(?i)nuclei.*?version.*?v?\d+\.\d+(?:\.\d+)?")
TEMPLATES_LOADED = re.compile(r"(?i)templates loaded for current scan:\s*[1-9]\d*")
LOADER_FAILURE = re.compile(
    r"(?i)\[(?:wrn|err|ftl)\]|could not (?:find|parse|load)|"
    r"no templates provided|unsigned or tampered|skipp(?:ed|ing)"
)


def yaml_files(path: Path) -> list[Path]:
    if path.is_file() and path.suffix.lower() in {".yaml", ".yml"}:
        return [path]
    if path.is_dir():
        return sorted((*path.rglob("*.yaml"), *path.rglob("*.yml")))
    return []


def read_yaml(file_path: Path) -> str:
    return file_path.read_text(encoding="utf-8", errors="replace")


def inspect_path(path: Path) -> tuple[set[str], list[str], list[str]]:
    capabilities: set[str] = set()
    warnings: list[str] = []
    blockers: list[str] = []
    for file_path in yaml_files(path):
        try:
            text = read_yaml(file_path)
        except OSError as exc:
            warnings.append(f"{file_path}: could not inspect file: {exc}")
            continue
        for pattern, label in CAPABILITIES:
            if pattern.search(text):
                capabilities.add(label)
        for pattern, message in DEPRECATED:
            if pattern.search(text):
                warnings.append(f"{file_path}: {message}")
        if not DIGEST.search(text):
            if re.search(r"(?m)^javascript\s*:", text):
                blockers.append(
                    f"{file_path}: unsigned custom JavaScript; Nuclei v3.11+ will skip it. "
                    "Review, sign, and revalidate."
                )
            if re.search(r"(?m)^code\s*:", text):
                blockers.append(
                    f"{file_path}: unsigned code template; review, sign, and use explicit -code."
                )
    return capabilities, warnings, blockers


def run(
    command: list[str], *, timeout: float, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
        cwd=cwd,
    )


def is_workflow(file_path: Path) -> bool:
    try:
        return bool(WORKFLOW.search(read_yaml(file_path)))
    except OSError:
        return False


def trust_protocol(file_path: Path) -> str | None:
    try:
        text = read_yaml(file_path)
    except OSError:
        return None
    if re.search(r"(?m)^javascript\s*:", text):
        return "javascript"
    if re.search(r"(?m)^code\s*:", text):
        return "code"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Strictly validate Nuclei templates/workflows and report elevated capabilities."
    )
    parser.add_argument("paths", nargs="+", type=Path, help="YAML file or directory")
    parser.add_argument("--nuclei", help="Nuclei binary path (default: resolve nuclei on PATH)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="maximum seconds for each Nuclei subprocess (default: 30)",
    )
    parser.add_argument(
        "--allow-unsigned-authoring",
        action="store_true",
        help="allow an intermediate structural pass for unsigned JavaScript/code",
    )
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    binary_name = args.nuclei or "nuclei"
    resolved_binary = shutil.which(binary_name)
    if not resolved_binary:
        print("error: nuclei is not installed or is not on PATH", file=sys.stderr)
        return 127
    binary = str(Path(resolved_binary).resolve())

    try:
        version = run([binary, "-nc", "-version"], timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print(f"error: nuclei -version exceeded {args.timeout:g} seconds", file=sys.stderr)
        return 124
    version_text = (version.stdout + version.stderr).strip()
    clean_version = ANSI.sub("", version_text)
    if clean_version:
        print(clean_version)
    if version.returncode or not NUCLEI_VERSION.search(clean_version):
        print("error: binary did not return a recognizable Nuclei version", file=sys.stderr)
        return 126

    invalid_input = False
    validation_failed = False
    unsigned_authoring = False
    for raw_path in args.paths:
        path = raw_path.expanduser().resolve()
        files = yaml_files(path)
        if not files:
            print(f"error: no .yaml or .yml files found at {path}", file=sys.stderr)
            invalid_input = True
            continue

        capabilities, warnings, blockers = inspect_path(path)
        print(f"\nValidating: {path}")
        for warning in warnings:
            print(f"warning: {warning}")
        if capabilities:
            print("Elevated capabilities detected:")
            for label in sorted(capabilities):
                print(f"  - {label}")
        if blockers:
            unsigned_authoring = True
            heading = (
                "Unsigned authoring prerequisites:"
                if args.allow_unsigned_authoring
                else "Blocking trust prerequisites:"
            )
            print(heading)
            for blocker in blockers:
                print(f"  - {blocker}")
            if not args.allow_unsigned_authoring:
                validation_failed = True

        for file_path in files:
            workflow = is_workflow(file_path)
            selector = "-w" if workflow else "-t"
            selected_path = file_path.name if workflow else str(file_path)
            command = [
                binary,
                "-nc",
                "-duc",
                "-no-stdin",
                "-validate",
                selector,
                selected_path,
            ]
            try:
                result = run(
                    command,
                    timeout=args.timeout,
                    cwd=file_path.parent if workflow else None,
                )
            except subprocess.TimeoutExpired:
                validation_failed = True
                print(
                    f"error: validation timed out after {args.timeout:g} seconds: {file_path}",
                    file=sys.stderr,
                )
                continue

            combined = (result.stdout + result.stderr).strip()
            loader_failure = bool(LOADER_FAILURE.search(ANSI.sub("", combined)))
            if result.returncode or loader_failure:
                validation_failed = True
                if combined:
                    print(combined)
                reason = f"exit code {result.returncode}" if result.returncode else "loader warning/error"
                print(f"validation failed ({reason}): {file_path}", file=sys.stderr)
            else:
                kind = "workflow + children" if workflow else "schema"
                print(f"  ok ({kind}): {file_path.name}")

            trust_kind = trust_protocol(file_path)
            if trust_kind and not args.allow_unsigned_authoring:
                trust_command = [binary, "-nc", "-duc", "-no-stdin", "-vv"]
                if trust_kind == "code":
                    trust_command.append("-code")
                trust_command.extend(["-t", str(file_path)])
                try:
                    trust_result = run(trust_command, timeout=args.timeout)
                except subprocess.TimeoutExpired:
                    validation_failed = True
                    print(
                        f"error: trust loading timed out after {args.timeout:g} seconds: {file_path}",
                        file=sys.stderr,
                    )
                    continue
                trust_output = (trust_result.stdout + trust_result.stderr).strip()
                trust_failed = (
                    bool(trust_result.returncode)
                    or bool(LOADER_FAILURE.search(ANSI.sub("", trust_output)))
                    or not TEMPLATES_LOADED.search(ANSI.sub("", trust_output))
                )
                if trust_failed:
                    validation_failed = True
                    if trust_output:
                        print(trust_output)
                    print(
                        f"trust loading failed for {trust_kind}: {file_path}",
                        file=sys.stderr,
                    )
                else:
                    print(f"  ok ({trust_kind} signature/load): {file_path.name}")

    if validation_failed:
        return 1
    if invalid_input:
        return 2
    if unsigned_authoring:
        print("\nStructural validation passed; unsigned trust prerequisites remain.")
    else:
        print("\nAll supplied templates passed strict Nuclei validation and loader checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
