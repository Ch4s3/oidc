"""Publish the selected OIDC source tree using a fresh Actions identity."""

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import archive

ORIGIN = "https://forgepm.org"
ISSUER = "https://token.actions.githubusercontent.com"
PACKAGE = archive.PACKAGE
# The release version appears in one place, forge.toml, so a bump cannot leave a stale agent.
USER_AGENT = "OIDC-Release/" + tomllib.loads(Path("forge.toml").read_text())["package"]["version"]


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


private_http = urllib.request.build_opener(RejectRedirect())


def request_json(url, step, *, payload=None, headers=None, expected=200):
    try:
        req = urllib.request.Request(url, data=payload, headers=headers or {})
        with private_http.open(req, timeout=20) as response:
            if response.status != expected:
                sys.exit(f"{step} responded with HTTP {response.status}")
            data = response.read(131073)
            if len(data) > 131072:
                sys.exit(f"{step} exceeded the response size limit")
            return json.loads(data)
    except urllib.error.HTTPError as error:
        sys.exit(f"{step} responded with HTTP {error.code}")
    except (OSError, ValueError):
        sys.exit(f"{step} did not return a valid response")


def forgepm_json(url, step, payload, headers):
    if not url.startswith(ORIGIN + "/"):
        sys.exit("Unexpected ForgePM endpoint")
    header_bytes = "".join(f"{name}: {value}\n" for name, value in headers.items()).encode()
    with os.fdopen(os.memfd_create("forgepm-publish"), "wb+") as body:
        body.write(payload)
        body.flush()
        body.seek(0)
        process = subprocess.run(
            ["curl", "--disable", "--silent", "--show-error", "--proto", "=https",
             "--connect-timeout", "8", "--max-time", "30", "--max-filesize", "131072",
             "--user-agent", USER_AGENT, "--header", "@-",
             "--data-binary", f"@/proc/self/fd/{body.fileno()}",
             "--write-out", "\n%{http_code}\t%header{cf-ray}\t%header{cf-mitigated}", url],
            input=header_bytes, capture_output=True, check=False, pass_fds=(body.fileno(),),
            env={key: value for key, value in os.environ.items()
                 if key not in ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "FORGE_TOKEN")},
        )
    if process.returncode:
        sys.exit(f"{step} failed at the HTTPS transport (curl {process.returncode})")
    response, _, metadata = process.stdout.rpartition(b"\n")
    status, _, edge = metadata.partition(b"\t")
    if status != b"201":
        ray, _, mitigation = edge.partition(b"\t")
        trace = f", Cloudflare ray {ray.decode()}" if re.fullmatch(rb"[a-f0-9]+-[A-Z]+", ray) else ""
        challenge = ", Cloudflare challenge" if mitigation == b"challenge" else ""
        sys.exit(f"{step} responded with HTTP {status.decode()}{trace}{challenge}")
    try:
        value = json.loads(response)
    except ValueError:
        sys.exit(f"{step} did not return valid JSON")
    if not isinstance(value, dict):
        sys.exit(f"{step} did not return a JSON object")
    return value


def actions_assertion():
    url = urllib.parse.urlsplit(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"])
    host = url.hostname or ""
    if (
        url.scheme != "https"
        or url.username is not None
        or url.port not in (None, 443)
        or url.fragment
        or not (host == "actions.githubusercontent.com" or host.endswith(".actions.githubusercontent.com"))
    ):
        sys.exit("Unexpected GitHub Actions identity endpoint")
    query = urllib.parse.parse_qsl(url.query)
    query = [(name, value) for name, value in query if name != "audience"]
    query.append(("audience", ORIGIN))
    endpoint = url._replace(query=urllib.parse.urlencode(query)).geturl()
    response = request_json(
        endpoint,
        "GitHub Actions token request",
        headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]},
    )
    assertion = response.get("value", "")
    if not isinstance(assertion, str) or not 0 < len(assertion) <= 12288:
        sys.exit("GitHub Actions did not return a usable assertion")
    return assertion


def report_identity_shape(assertion):
    header, claims, _ = assertion.split(".")
    header, claims = [
        json.loads(base64.urlsafe_b64decode(section + "=" * (-len(section) % 4)))
        for section in (header, claims)
    ]
    repository = os.environ["GITHUB_REPOSITORY"]
    checks = {
        "algorithm": header.get("alg") == "RS256",
        "issuer": claims.get("iss") == ISSUER,
        "audience": claims.get("aud") == ORIGIN,
        "repository": claims.get("repository", "").casefold() == repository.casefold(),
        "protected branch": claims.get("ref") == "refs/heads/main"
            and claims.get("ref_protected") in (True, "true"),
        "dispatch event": claims.get("event_name") == "workflow_dispatch",
        "environment": claims.get("environment") == "forgepm",
        "workflow": claims.get("workflow_ref", "").casefold()
            == f"{repository}/.github/workflows/publish.yml@refs/heads/main".casefold(),
    }
    for name, success in checks.items():
        print(f"Identity claim {name} {'matched' if success else 'did not match'}")
    if not all(checks.values()):
        sys.exit("GitHub's identity claims did not match the release configuration")


def publish(assertion):
    manifest = tomllib.loads(Path("forge.toml").read_text())["package"]
    version = manifest["version"]
    if manifest["name"] != PACKAGE or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        sys.exit("Expected a stable OIDC release")
    sha = os.environ["GITHUB_SHA"]
    tarball = archive.build(sha)
    checksum = hashlib.sha256(tarball).hexdigest()
    result = forgepm_json(
        ORIGIN + "/api/v1/auth/oidc",
        "ForgePM trusted publishing exchange",
        payload=json.dumps({"provider": "github", "token": assertion, "package": PACKAGE}).encode(),
        headers={"Content-Type": "application/json"},
    )
    key = result.get("key", "")
    if not isinstance(key, str) or not re.fullmatch(r"fpm_oidc_[a-f0-9]{64}", key):
        sys.exit("ForgePM did not return a scoped workload credential")
    boundary = f"{PACKAGE}-" + secrets.token_hex(24)
    multipart = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"checksum\"\r\n\r\n{checksum}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"tarball\"; filename=\"{PACKAGE}-{version}.tar.gz\"\r\n"
        "Content-Type: application/gzip\r\n\r\n"
    ).encode() + tarball + f"\r\n--{boundary}--\r\n".encode()
    response = forgepm_json(
        f"{ORIGIN}/api/v1/packages/{PACKAGE}/releases",
        "ForgePM release upload",
        payload=multipart,
        headers={"Authorization": "Bearer " + key, "Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    if response.get("checksum") != checksum:
        sys.exit("ForgePM reported a different release checksum")
    verify_release(version, checksum)


def public_get(path):
    response = subprocess.run(
        ["curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
         "--connect-timeout", "8", "--max-time", "25", "--max-filesize", "16777216",
         "--user-agent", USER_AGENT, ORIGIN + path],
        capture_output=True, check=False,
        env={key: value for key, value in os.environ.items()
             if key not in ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "FORGE_TOKEN")},
    )
    if response.returncode:
        sys.exit(f"Public verification request failed (curl {response.returncode})")
    return response.stdout


def verify_release(version, checksum):
    route = f"/api/v1/packages/{PACKAGE}/releases/{version}"
    metadata = json.loads(public_get(route))
    if metadata.get("checksum") != checksum:
        sys.exit("ForgePM's release checksum does not match the expected archive")
    if hashlib.sha256(public_get(route + "/download")).hexdigest() != checksum:
        sys.exit("Downloaded release checksum does not match the expected archive")
    result = f"Verified the public OIDC {version} download. SHA-256 {checksum}"
    print(result)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(result + "\n")


def main():
    if os.environ.get("FORGE_TOKEN"):
        sys.exit("This workflow requires GitHub OIDC without a stored ForgePM token")
    assertion = actions_assertion()
    report_identity_shape(assertion)
    if os.environ.get("PUBLISH") == "true":
        publish(assertion)


if __name__ == "__main__":
    main()
