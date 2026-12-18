#!/usr/bin/env python3
"""Regenerate test/support/fixtures.march: signed tokens and key sets for tests.

Needs only the Python standard library and the `openssl` command. Every run
makes new throwaway keys inside a private temporary directory; they are never
printed or written anywhere else, so the output differs between runs.

    python3 scripts/make_fixtures.py
"""
import base64
import json
import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "test", "support", "fixtures.march")

AUDIENCE = "https://forgepm.org"
NOW = 1797440100

# Same claims as the public fixture in test/oidc_test.march.
STANDARD = {
    "iss": "https://token.actions.githubusercontent.com",
    "sub": "repo:example/beacon:environment:forgepm",
    "aud": AUDIENCE,
    "iat": 1797440000,
    "nbf": 1797440000,
    "exp": 1797440300,
    "jti": "synthetic-beacon-fixture",
    "repository": "example/beacon",
    "repository_id": "12345",
    "repository_owner_id": "98765",
    "workflow_ref": "example/beacon/.github/workflows/release.yml@refs/heads/main",
    "ref": "refs/heads/main",
    "ref_protected": "true",
    "environment": "forgepm",
    "event_name": "workflow_dispatch",
    "run_id": "123456",
    "run_attempt": "1",
    "sha": "0123456789abcdef0123456789abcdef01234567",
}

# Name -> claim changes; None removes the claim. All are signed by key-a.
WORKFLOW_REF = STANDARD["workflow_ref"]
VARIANTS = {
    "other_repository": {"repository_id": "12346"},
    "other_owner": {"repository_owner_id": "98766"},
    "push_event": {"event_name": "push"},
    # Only the ref moves, so the branch rule is the one that must refuse it.
    "other_branch": {"ref": "refs/heads/dev"},
    "unprotected": {"ref_protected": "false"},
    "protected_bool": {"ref_protected": True},
    "other_workflow": {
        "workflow_ref": "example/beacon/.github/workflows/other.yml@refs/heads/main",
    },
    "reusable": {
        "job_workflow_ref": "example/shared/.github/workflows/publish.yml@refs/heads/main",
    },
    "direct_explicit": {"job_workflow_ref": WORKFLOW_REF},
    "job_ref_number": {"job_workflow_ref": 7},
    "no_environment": {"environment": None},
    "other_environment": {"environment": "staging"},
    "id_zero": {"repository_id": "0"},
    "id_leading_zero": {"repository_id": "012345"},
    "id_number": {"repository_id": 12345},
    "id_max": {"repository_id": "9007199254740991"},
    "id_over": {"repository_id": "9007199254740992"},
    "sha_upper": {"sha": "0123456789ABCDEF0123456789ABCDEF01234567"},
    "sha_short": {"sha": "0123456789abcdef0123456789abcdef0123456"},
    "attempt_zero": {"run_attempt": "0"},
    "no_run_id": {"run_id": None},
    "workflow_other_repository": {
        "workflow_ref": "example/other/.github/workflows/release.yml@refs/heads/main",
    },
    # The workflow ref follows the repository, so only the missing slash is wrong.
    "repository_no_slash": {
        "repository": "beacon",
        "workflow_ref": "beacon/.github/workflows/release.yml@refs/heads/main",
    },
}


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def compact(value):
    return json.dumps(value, separators=(",", ":"))


def openssl(*args, data=None):
    return subprocess.run(
        ["openssl", *args], input=data, check=True, capture_output=True
    ).stdout


def make_key(directory, name, kind):
    path = os.path.join(directory, name + ".pem")
    if kind == "rsa":
        args = ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
    else:
        args = ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
    pem = openssl(*args)
    # Create it owner-only before any key bytes are written.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    return path


def public_der(path):
    return openssl("pkey", "-in", path, "-pubout", "-outform", "DER")


def rsa_modulus(path):
    # The 2048-bit modulus is the 256 bytes after the INTEGER header in the DER.
    der = public_der(path)
    marker = b"\x02\x82\x01\x01\x00"
    start = der.index(marker) + len(marker)
    return der[start : start + 256]


def ec_point(path):
    der = public_der(path)
    return der[-64:-32], der[-32:]


def sign(path, header, claims):
    signing_input = (b64(compact(header).encode()) + "." + b64(compact(claims).encode()))
    signature = openssl("dgst", "-sha256", "-sign", path, data=signing_input.encode())
    return signing_input + "." + b64(signature)


def rsa_jwk(kid, modulus, extra=None):
    jwk = {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": b64(modulus), "e": "AQAB"}
    jwk.update(extra or {})
    return jwk


def key_set(*jwks):
    return compact({"keys": list(jwks)})


def march_string(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main():
    with tempfile.TemporaryDirectory() as directory:
        os.chmod(directory, 0o700)
        path_a = make_key(directory, "a", "rsa")
        path_b = make_key(directory, "b", "rsa")
        path_ec = make_key(directory, "ec", "ec")
        n_a, n_b = rsa_modulus(path_a), rsa_modulus(path_b)
        x, y = ec_point(path_ec)

        jwk_a = rsa_jwk("key-a", n_a)
        jwk_b = rsa_jwk("key-b", n_b)
        jwk_ec = {
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
            "kid": "key-ec", "x": b64(x), "y": b64(y),
        }
        jwk_rsa_extra = rsa_jwk(
            "key-rsa-extra", n_b,
            {"key_ops": ["verify"], "x5t": "dGVzdA", "x5c": ["AAAA"]},
        )
        others = [rsa_jwk("other-%02d" % i, n_b) for i in range(1, 33)]

        def token(path, kid, claims):
            return sign(path, {"alg": "RS256", "kid": kid, "typ": "JWT"}, claims)

        def variant(changes):
            claims = dict(STANDARD)
            for name, value in changes.items():
                if value is None:
                    del claims[name]
                else:
                    claims[name] = value
            return claims

        values = {
            "keys_a": key_set(jwk_a),
            "keys_b": key_set(jwk_b),
            "keys_ab": key_set(jwk_a, jwk_b),
            "keys_mixed": key_set(jwk_a, jwk_ec, jwk_rsa_extra),
            "keys_empty": key_set(),
            "keys_33": key_set(jwk_a, *others),
            # A repeated member, which a strict parser must refuse.
            "keys_duplicate": '{"keys":[%s],"keys":[%s]}' % (compact(jwk_a), compact(jwk_a)),
            "token_a": token(path_a, "key-a", STANDARD),
            "token_b": token(path_b, "key-b", STANDARD),
        }
        variants = {
            name: token(path_a, "key-a", variant(changes))
            for name, changes in VARIANTS.items()
        }

    lines = [
        "-- Generated by scripts/make_fixtures.py. Do not edit.",
        "mod OidcFixtures do",
        "",
    ]
    for name, text in values.items():
        lines += ["  fn %s() : String do" % name, "    " + march_string(text), "  end", ""]
    lines += [
        "  fn audience() : String do",
        "    " + march_string(AUDIENCE),
        "  end",
        "",
        "  fn now() : Int do",
        "    %d" % NOW,
        "  end",
        "",
        "  fn token(name : String) : String do",
        "    match name do",
    ]
    for name, text in variants.items():
        # forge format puts a long arm body in its own block; match it.
        lines += ["    %s -> do" % march_string(name), "      " + march_string(text), "    end"]
    lines += [
        '    _ -> panic("unknown fixture variant: " ++ name)',
        "    end",
        "  end",
        "",
        "end",
        "",
    ]
    with open(OUT, "w") as handle:
        handle.write("\n".join(lines))


if __name__ == "__main__":
    main()
