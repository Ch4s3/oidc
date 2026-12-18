"""Build and run an example app against OIDC as a clean consumer would receive it.

    check_consumer.py EXAMPLE (--archive FILE | --version X.Y.Z) [--build-only]

Runs the first `forge` on PATH, or the binary named by $FORGE.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ORIGIN = "https://forgepm.org"
PACKAGE = "oidc"
BUILD_TIMEOUT = 600
RUN_TIMEOUT = 60
NETWORK_TIMEOUT = 30
DOWNLOAD_LIMIT = 16 * 1024 * 1024


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


http = urllib.request.build_opener(RejectRedirect())


def run(command, cwd, timeout):
    print("+", " ".join(command), flush=True)
    try:
        return subprocess.run(
            command, cwd=cwd, check=False, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        sys.exit(f"{command[-1]} did not finish within {timeout} s")


def fetch(path):
    request = urllib.request.Request(ORIGIN + path, headers={"User-Agent": "oidc-release-check"})
    try:
        with http.open(request, timeout=NETWORK_TIMEOUT) as response:
            data = response.read(DOWNLOAD_LIMIT + 1)
    except (OSError, ValueError) as error:
        sys.exit(f"Could not fetch {path}: {error}")
    if len(data) > DOWNLOAD_LIMIT:
        sys.exit(f"{path} exceeded the size limit")
    return data


def published_checksum(version):
    """Download the release and return its SHA-256, which must equal the metadata's."""
    route = f"/api/v1/packages/{PACKAGE}/releases/{version}"
    try:
        expected = json.loads(fetch(route)).get("checksum")
    except (ValueError, AttributeError):
        sys.exit("The release metadata is not a JSON object")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        sys.exit("The release metadata has no usable checksum")
    actual = hashlib.sha256(fetch(route + "/download")).hexdigest()
    if actual != expected.lower():
        sys.exit(f"The downloaded archive's SHA-256 {actual} differs from the metadata's {expected}")
    return actual


def check_lock(app, checksum):
    lock = (app / "forge.lock").read_text() if (app / "forge.lock").is_file() else ""
    recorded = re.findall(r"[0-9a-fA-F]{64}", lock)
    if checksum not in [r.lower() for r in recorded]:
        sys.exit("forge.lock does not record the published checksum")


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

    with tempfile.TemporaryDirectory(prefix="oidc-consumer-") as work:
        work = Path(work)
        if args.archive:
            package = extract(args.archive.resolve(), work / "archive")
            dependency = f"path = {json.dumps(str(package))}"
        else:
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
                sys.exit("--version must look like X.Y.Z")
            checksum = published_checksum(args.version)
            dependency = f'registry = "forge", version = "{args.version}"'
        app = work / "app"
        shutil.copytree(args.example, app, ignore=shutil.ignore_patterns(".march", ".forge"))
        rewrite_dependency(app / "forge.toml", dependency)

        for step in ("deps", "build"):
            result = run([forge, step], app, BUILD_TIMEOUT)
            show(result)
            if result.returncode:
                sys.exit(f"forge {step} failed")
            if step == "deps" and args.version:
                check_lock(app, checksum)
        built = re.findall(r"^built: (.+)$", result.stdout, re.MULTILINE)
        if len(built) != 1:
            sys.exit("forge build did not report one built binary")
        if args.build_only:
            return
        result = run([built[0]], app, RUN_TIMEOUT)
        show(result)
        if result.returncode:
            sys.exit(f"The example exited with status {result.returncode}")


if __name__ == "__main__":
    main()
