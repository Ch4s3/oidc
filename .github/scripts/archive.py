"""Build the OIDC source archive that is published and that CI checks as a consumer."""

import subprocess
import sys

PACKAGE = "oidc"
SOURCES = [".march-version", "LICENSE", "README.md", "forge.toml", "examples", "lib", "native", "test"]


def build(sha):
    return subprocess.check_output(
        ["git", "archive", "--format=tar.gz", f"--prefix={PACKAGE}/", sha, "--", *SOURCES]
    )


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: archive.py OUTPUT [SHA]")
    with open(sys.argv[1], "wb") as out:
        out.write(build(sys.argv[2] if len(sys.argv) == 3 else "HEAD"))


if __name__ == "__main__":
    main()
