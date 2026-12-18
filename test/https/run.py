"""Check Oidc.Https against a local TLS server: framing, redirects, time and size limits, trust.

    python3 test/https/run.py [--race] [--race-one]

Runs the first `forge` on PATH, or the binary named by $FORGE. Needs `openssl` on PATH. Builds
test/https/probe, makes a throwaway CA and certificates in a temporary directory, serves them
from threads of this process on 127.0.0.1, and runs the probe once per row with SSL_CERT_FILE
naming the CA. Every probe run has a hard timeout enforced here, so a hang fails its row and
never stalls CI. The servers are threads of this process and die with it.

`--race` adds a row of 16 concurrent fetches with 16 concurrent RS256 checks, 20 times. On macOS
it hangs at March v0.10.0 and cb87e37: scheduler threads wait forever on an OpenSSL rwlock taken
inside March's own TLS (SSL_CTX_new), a runtime fault this library cannot fix. CI runs it on Linux
only. The row's hard timeout turns the hang into a failure.

`--race-one` adds the production pattern: one fetch, as for a single key refresh, with 16
concurrent RS256 checks, 20 times. It hangs on macOS too: 4 of 20 runs at v0.10.0, with the fetch
in SSL_CTX_new and the checks all waiting on the same OpenSSL lock. CI runs it on Linux only.

The memory row reads the probe's own peak resident size (System.mem_peak_bytes, getrusage on
both macOS and Linux). For a second opinion on macOS, `ps -o rss= -p PID` against a running
`probe leak` gives the same picture; it is not used here because it is not portable.
"""

import argparse
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROBE = HERE / "probe"

KEYS = (
    b'{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture-key","n":"x6zQ","e":"AQAB"}]}'
)
LIMIT = 98304

OPENSSL_CONFIG = """
[req]
distinguished_name = dn
prompt = no
[dn]
CN = oidc https harness
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[localhost_ext]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[other_ext]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:other.example
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=60)


def make_certificates(work):
    """A trusted CA with leaves for localhost and other.example, and a CA nobody trusts."""
    (work / "openssl.cnf").write_text(OPENSSL_CONFIG)
    for ca in ("ca", "stranger"):
        openssl(
            "req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-config", "openssl.cnf", "-extensions", "ca_ext",
            "-subj", f"/CN=oidc harness {ca}", "-keyout", f"{ca}.key", "-out", f"{ca}.pem",
            cwd=work,
        )
    for leaf in ("localhost", "other"):
        openssl(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", "openssl.cnf",
            "-subj", f"/CN={leaf}", "-keyout", f"{leaf}.key", "-out", f"{leaf}.csr",
            cwd=work,
        )
        openssl(
            "x509", "-req", "-in", f"{leaf}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", str(secrets.randbits(63)), "-days", "2",
            "-extfile", "openssl.cnf", "-extensions", f"{leaf}_ext", "-out", f"{leaf}.pem",
            cwd=work,
        )


def response(body, extra=b""):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        + extra
        + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
    )


def chunked(body):
    half = len(body) // 2
    parts = [body[:half], body[half:]]
    encoded = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts)
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + encoded + b"0\r\n\r\n"


class Server:
    """A TLS server on 127.0.0.1 that answers by path and records every path it was asked for."""

    def __init__(self, cert, key, handshake=True):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.handshake = handshake
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=128)
        self.port = self.listener.getsockname()[1]
        self.paths = []
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.held = []
        threading.Thread(target=self.serve, daemon=True).start()

    def stop(self):
        self.stopping.set()
        self.listener.close()
        for conn in self.held:
            conn.close()

    def serve(self):
        while not self.stopping.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            if not self.handshake:
                # Accepts the connection and never speaks.
                self.held.append(conn)
                continue
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, raw):
        raw.settimeout(15)
        try:
            conn = self.context.wrap_socket(raw, server_side=True)
        except (OSError, ssl.SSLError):
            raw.close()
            return
        try:
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                data = conn.recv(4096)
                if not data:
                    return
                request += data
            path = request.split(b" ", 2)[1].decode("latin-1")
            with self.lock:
                self.paths.append(path)
            self.answer(conn, path)
        except (OSError, ssl.SSLError, IndexError):
            pass
        finally:
            conn.close()

    def answer(self, conn, path):
        if path == "/keys":
            conn.sendall(response(KEYS))
        elif path == "/chunked":
            conn.sendall(chunked(KEYS))
        elif path == "/redirect":
            conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /keys\r\nContent-Length: 0\r\n\r\n")
        elif path == "/stall":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            self.stopping.wait(10)
            return
        elif path == "/trickle":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(40):
                if self.stopping.wait(0.5):
                    return
                conn.sendall(b"x")
            return
        elif path == "/large":
            conn.sendall(response(b"x" * (LIMIT + 1)))
        elif path == "/endless":
            # No length, then 16 KiB blocks for up to 10 s or 4 MiB: only the client's own read
            # cap can end this early.
            conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            block = b"x" * 16384
            ends = time.monotonic() + 10
            for _ in range(256):
                if self.stopping.is_set() or time.monotonic() > ends:
                    return
                conn.sendall(block)
                time.sleep(0.01)
            return
        elif path == "/close-delimited":
            conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + KEYS)
        elif path == "/truncated":
            # No length, then the TCP connection ends with no close_notify: the body may be cut.
            conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + KEYS)
            conn.shutdown(socket.SHUT_RDWR)
            return
        elif path == "/length-unclean":
            # A complete length-framed response, then no close_notify, as many servers do.
            conn.sendall(response(KEYS))
            conn.shutdown(socket.SHUT_RDWR)
            return
        else:
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        # Python sends close_notify only from unwrap().
        conn.unwrap()


def build_probe(forge):
    result = subprocess.run(
        [forge, "build"], cwd=PROBE, capture_output=True, text=True, timeout=900, check=False
    )
    if result.returncode:
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        sys.exit("the probe does not build")
    built = re.findall(r"^built: (.+)$", result.stdout, re.MULTILINE)
    if len(built) != 1:
        sys.exit("forge build did not report one built binary")
    path = Path(built[0])
    return path if path.is_absolute() else PROBE / path


def run_probe(probe, args, env, limit_s):
    """The probe's stdout and seconds taken, or None for stdout if it outlived `limit_s`."""
    began = time.monotonic()
    try:
        result = subprocess.run(
            [str(probe), *args], env=env, capture_output=True, text=True, timeout=limit_s
        )
    except subprocess.TimeoutExpired:
        return None, time.monotonic() - began
    return result.stdout, time.monotonic() - began


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--race", action="store_true", help="add the concurrency row")
    parser.add_argument(
        "--race-one", action="store_true", help="add the row of one fetch with 16 RS256 checks"
    )
    options = parser.parse_args()
    forge = os.environ.get("FORGE") or shutil.which("forge")
    if not forge:
        sys.exit("forge is not on PATH and FORGE is not set")
    if not shutil.which("openssl"):
        sys.exit("openssl is not on PATH")
    probe = build_probe(forge)

    failures = []
    with tempfile.TemporaryDirectory(prefix="oidc-https-") as work:
        work = Path(work)
        make_certificates(work)
        (work / "no-certs").mkdir()
        trusted = dict(os.environ, SSL_CERT_FILE=str(work / "ca.pem"), SSL_CERT_DIR=str(work / "no-certs"))
        untrusted = dict(trusted, SSL_CERT_FILE=str(work / "stranger.pem"))

        main_server = Server(work / "localhost.pem", work / "localhost.key")
        other_name = Server(work / "other.pem", work / "other.key")
        silent = Server(work / "localhost.pem", work / "localhost.key", handshake=False)
        servers = [main_server, other_name, silent]

        def get(server, path, env=trusted):
            return ["get", str(server.port), path], env

        # (name, probe args and environment, expected stdout pattern, time limit s, extra check)
        rows = [
            ("length framing", get(main_server, "/keys"), rf"ok 200 {len(KEYS)}", None, None),
            ("chunked framing", get(main_server, "/chunked"), rf"ok 200 {len(KEYS)}", None, None),
            ("close-delimited, clean close", get(main_server, "/close-delimited"),
             rf"ok 200 {len(KEYS)}", None, None),
            ("length framing, unclean close", get(main_server, "/length-unclean"),
             rf"ok 200 {len(KEYS)}", None, None),
            ("close-delimited, unclean close", get(main_server, "/truncated"), "error", None, None),
            ("not found is still a reply", get(main_server, "/missing"), "ok 404 0", None, None),
            ("redirect not followed", get(main_server, "/redirect"), "ok 302 0", None,
             lambda: "/keys" not in main_server.paths),
            ("CR LF in the path is refused unsent", get(main_server, "/keys\r\nX-Evil: 1"),
             "error", None, lambda: not main_server.paths),
            ("stall after headers", get(main_server, "/stall"), "error", 4, None),
            ("trickle", get(main_server, "/trickle"), "error", 6, None),
            ("response over 98,304 bytes", get(main_server, "/large"), "error", None, None),
            ("endless response stops at the read cap", get(main_server, "/endless"), "error", 2, None),
            ("TCP accepted, no handshake", get(silent, "/keys"), "error", 4, None),
            ("CA not trusted", get(main_server, "/keys", untrusted), "error", None, None),
            ("certificate for other.example", get(other_name, "/keys"), "error", None, None),
            ("leak: 500 requests", (["leak", str(main_server.port), "500"], trusted),
             r"rss 50 (\d+)\nrss 500 (\d+)\nfailures 0", 120, None),
        ]
        if options.race:
            rows.append(
                ("16 fetches with 16 RS256 checks, 20 rounds",
                 (["race", str(main_server.port), "20"], trusted), "rounds 20 of 20", 60, None)
            )
        if options.race_one:
            rows.append(
                ("1 fetch with 16 RS256 checks, 20 rounds",
                 (["race-one", str(main_server.port), "20"], trusted), "rounds 20 of 20", 60, None)
            )

        try:
            for name, (args, env), expected, limit_s, check in rows:
                main_server.paths.clear()
                hard_limit = limit_s if limit_s else 30
                stdout, took = run_probe(probe, args, env, hard_limit + 5)
                problem = None
                if stdout is None:
                    problem = f"hung: killed after {hard_limit + 5} s"
                elif not re.fullmatch(expected, stdout.strip()):
                    problem = f"printed {stdout.strip()!r}"
                elif limit_s and took >= limit_s:
                    problem = f"took {took:.2f} s, limit {limit_s} s"
                elif check and not check():
                    problem = f"server saw {main_server.paths!r}"
                elif name.startswith("leak"):
                    first, last = map(int, re.fullmatch(expected, stdout.strip()).groups())
                    grown = last - first
                    print(f"     resident peak after 50: {first} B, after 500: {last} B")
                    if grown > 10 * 1024 * 1024:
                        problem = f"resident size grew {grown} bytes"
                status = "FAIL" if problem else "ok  "
                print(f"{status} {took:6.2f} s  {name}" + (f": {problem}" if problem else ""), flush=True)
                if problem:
                    failures.append(name)
        finally:
            for server in servers:
                server.stop()

    if failures:
        sys.exit(f"{len(failures)} row(s) failed: {', '.join(failures)}")
    print("all rows passed")


if __name__ == "__main__":
    main()
