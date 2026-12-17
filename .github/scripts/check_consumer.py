"""Build and run an example app against OIDC as a clean consumer would receive it.

    check_consumer.py EXAMPLE --archive FILE
    check_consumer.py EXAMPLE --version X.Y.Z [--build-only]

Runs the first `forge` on PATH, or the binary named by $FORGE.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def run(command, cwd):
    print("+", " ".join(command), flush=True)
    return subprocess.run(command, cwd=cwd, check=False, capture_output=True, text=True)


def show(result):
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)


def rewrite_dependency(manifest, source):
    """Replace only the source of the `oidc` dependency; its grant must survive."""
    lines = manifest.read_text().splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if re.match(r"\s*oidc\s*=", line)]
    if len(hits) != 1:
        sys.exit(f"Expected exactly one oidc dependency line in {manifest}, found {len(hits)}")
    grant = re.search(r"grant\s*=\s*\[[^\]]*\]", lines[hits[0]])
    if not grant:
        sys.exit("The oidc dependency line has no grant")
    lines[hits[0]] = f"oidc = {{ {source}, {grant.group(0)} }}\n"
    manifest.write_text("".join(lines))


def extract(archive, destination):
    with tarfile.open(archive) as tar:
        tar.extractall(destination, filter="data")
    package = destination / "oidc"
    if not (package / "forge.toml").is_file():
        sys.exit("The archive has no oidc/forge.toml")
    return package


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("example", type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path)
    source.add_argument("--version")
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()

    forge = os.environ.get("FORGE") or shutil.which("forge")
    if not forge:
        sys.exit("forge is not on PATH and FORGE is not set")
    if args.build_only and args.archive:
        sys.exit("--build-only applies to --version")

    with tempfile.TemporaryDirectory(prefix="oidc-consumer-") as work:
        work = Path(work)
        if args.archive:
            package = extract(args.archive.resolve(), work / "archive")
            dependency = f"path = {json.dumps(str(package))}"
        else:
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
                sys.exit("--version must look like X.Y.Z")
            dependency = f'registry = "forge", version = "{args.version}"'
        app = work / "app"
        shutil.copytree(args.example, app, ignore=shutil.ignore_patterns(".march", ".forge"))
        rewrite_dependency(app / "forge.toml", dependency)

        for step in ("deps", "build"):
            result = run([forge, step], app)
            show(result)
            if result.returncode:
                sys.exit(f"forge {step} failed")
        built = re.findall(r"^built: (.+)$", result.stdout, re.MULTILINE)
        if len(built) != 1:
            sys.exit("forge build did not report one built binary")
        if args.build_only:
            return
        result = run([built[0]], app)
        show(result)
        if result.returncode:
            sys.exit(f"The example exited with status {result.returncode}")


if __name__ == "__main__":
    main()
