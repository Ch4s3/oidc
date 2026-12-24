# OIDC for March

Verify GitHub Actions identity tokens in a native March application. The library checks the RS256 signature with OpenSSL, the issuer, the audience and the time window. It can fetch and cache GitHub's signing keys. It turns verified claims into a typed identity that a policy can accept or deny.

It supports March v0.10.0 and commit cb87e37eac47481bbcc2201de72ab683a99d0d7c. CI builds and tests with March v0.10.0 on Linux x86-64 and macOS arm64. Commit cb87e37 is checked by hand before each release. Other versions are not tested.

## Install

Add the package from the Forge registry. The grants are the capabilities the library may use on your behalf. Grant these:

```toml
[deps]
oidc = { registry = "forge", version = "0.2.0", grant = ["IO.Foreign", "IO.Clock", "IO.Mut(\"example:github-keys\")", "IO.NetConnect", "IO.NetConnect.TLS"] }

[ffi]
dependencies = ["oidc"]
```

| Grant | Used for |
|---|---|
| `IO.Foreign` | RS256 verification in native code |
| `IO.Clock` | Token times |
| `IO.Mut("<cache name>")` | The in-memory key cache. The name is the one you pass to `Oidc.Keys.open`. |
| `IO.NetConnect` | Fetching keys. Scope it to the hosts the library may reach, for example `IO.NetConnect("token.actions.githubusercontent.com:443")` for `Oidc.Source.github()`. A discovered source also needs the host of the `jwks_uri` its metadata names. |
| `IO.NetConnect.TLS` | The HTTPS connection |

If you only call `Oidc.check` with a key set you fetched yourself, `IO.Foreign` is enough.

A refused capability is a returned error, never a panic. A refused cache table is `StoreUnavailable` from `Oidc.Keys.open`. A refused clock or connection makes a check `Unavailable`.

The registry install cannot be tested before a version is published. Until then CI builds the same example against a release archive made by the publish script. After a release, the same consumer installs the published version from the registry.

### OpenSSL and native code

The package compiles one C file, `native/rs256.c`, against OpenSSL 3. You need a C compiler and the OpenSSL 3 headers and libraries.

CI installs these packages before building:

- Linux (Ubuntu 24.04): `clang libssl-dev zlib1g-dev libbrotli-dev libzstd-dev`
- macOS 15: `brew install openssl@3 blake3 zstd brotli`

March's own runtime needs the zlib, brotli, zstd and blake3 packages. The library itself uses only OpenSSL.

## Fetch and cache GitHub's keys

This is the whole of `examples/github_keys`. It opens a cache named `example:github-keys`, fetches GitHub's keys, checks that a token signed by a key GitHub does not publish is denied, and counts the keys:

```march
-- Fetches GitHub's real signing keys, checks that a token signed by a key GitHub does not publish is
-- denied, and counts the keys. CI builds this on every change but does not let a GitHub outage block
-- a merge, so it runs separately and may fail.
mod GithubKeys do

  needs IO.Foreign, IO.Clock, IO.Mut("example:github-keys"), IO.NetConnect, IO.NetConnect.TLS, IO.Console, IO.Process

  pfn count_keys(document : String) : Result(Int, Oidc.Error) do
    Result.map(Oidc.key_set(document), fn entries -> List.length(entries))
  end

  -- The fixture token from examples/verify_fixture. Its key, `fixture-key`, is not one of GitHub's.
  pfn foreign_token() do
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUta2V5IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwic3ViIjoicmVwbzpleGFtcGxlL2JlYWNvbjplbnZpcm9ubWVudDpmb3JnZXBtIiwiYXVkIjoiaHR0cHM6Ly9mb3JnZXBtLm9yZyIsImlhdCI6MTc5NzQ0MDAwMCwibmJmIjoxNzk3NDQwMDAwLCJleHAiOjE3OTc0NDAzMDAsImp0aSI6InN5bnRoZXRpYy1iZWFjb24tZml4dHVyZSIsInJlcG9zaXRvcnkiOiJleGFtcGxlL2JlYWNvbiIsInJlcG9zaXRvcnlfaWQiOiIxMjM0NSIsInJlcG9zaXRvcnlfb3duZXJfaWQiOiI5ODc2NSIsIndvcmtmbG93X3JlZiI6ImV4YW1wbGUvYmVhY29uLy5naXRodWIvd29ya2Zsb3dzL3JlbGVhc2UueW1sQHJlZnMvaGVhZHMvbWFpbiIsInJlZiI6InJlZnMvaGVhZHMvbWFpbiIsInJlZl9wcm90ZWN0ZWQiOiJ0cnVlIiwiZW52aXJvbm1lbnQiOiJmb3JnZXBtIiwiZXZlbnRfbmFtZSI6IndvcmtmbG93X2Rpc3BhdGNoIiwicnVuX2lkIjoiMTIzNDU2IiwicnVuX2F0dGVtcHQiOiIxIiwic2hhIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2NyJ9.qc--nITM4FPTysT6oy9hW0cA8c-woAZuz07TNJbh-Si5ZNcEGrIex2xmx-rEXgPIphYpdvZ2s1o9U1bAaAJHZS5oBD8JhWSR81a2B9_PG2FYCibf_wxL9L2svJsq2GCU3PNXLgjDWMmtclUKUqdLcl8tbjzgI2nRmb3x-W0qDP5nDQ4EZ0mUECvFcuCjwhUlRq1yjzqTSFKV15p466SIBbEJ266KavDRwiXtL0PuSOKd_TIlrKJmN6K6NOHtW1MwvkqO6xiv10oQ4wKOc5Yg3yFc8ItNB00fYBnecGnyv7874ukkngQ6ZbgMmcTAAFE8bTWDnpzY05hpYWLYs2NgfQ"
  end

  -- `main` has no `needs` bound of its own. March refuses a bound on any function that calls
  -- `Oidc.Keys.open`, `check` or `with_keys`, because the cache holds functions it cannot trace.
  -- The module's `needs` and the grants in forge.toml still limit what the program can do.
  fn main() : () do
    match Oidc.Keys.open(
      "example:github-keys",
      Oidc.Source.github(),
      Oidc.Keys.defaults()
    ) do
    Ok(cache) -> do
      -- On a cold cache this fetches the keys and reads the wall clock, then denies the token.
      -- `Unavailable` here would mean the fetch or the clock failed.
      match Oidc.Keys.check(cache, foreign_token(), "https://forgepm.org") do
      Err(Denied) -> do
        match Oidc.Keys.with_keys(cache, count_keys) do
        Ok(count) -> report(count)
        Err(_) -> fail()
        end
      end
      _ -> fail()
      end
    end
    Err(_) -> fail()
    end
  end

  pfn report(count : Int) do
    Authority.must(
      println("fetched " ++ String.from_int(count) ++ " GitHub signing keys")
    )
  end

  pfn fail() do
    Authority.must(println("could not fetch GitHub signing keys"))
    Authority.must(Process.exit(1))
  end

end
```

It prints `fetched <n> GitHub signing keys`, or exits 1 if it cannot fetch them or the token is not denied. CI builds it on every change and runs it without letting a GitHub outage block a merge.

`main` has no `needs` bound of its own. At both supported March versions, `forge check` refuses a `needs` bound on any function that calls `Oidc.Keys.open`, `Oidc.Keys.check` or `Oidc.Keys.with_keys`, because the cache holds functions that the capability analysis cannot trace. The error is `cap_bound`: the body "invokes a function value whose origin the capability analysis cannot trace". This also holds when the call is inside a lambda that the bounded function passes on. A helper that is polymorphic in its capabilities, such as `fn run(f : () -> Result(a, String) needs c) : Result(a, String) needs c`, can run such a lambda if the function that writes the lambda has no bound. Such a function must either have no `needs` bound or be bounded by `needs IO`, which in turn requires `needs IO` on its module. The module's `needs` and the grants in `forge.toml` are still enforced either way. The scoped `IO.Mut("example:github-keys")` grant is enforced: opening a cache under another name returns `StoreUnavailable`.

To verify a token against a cache, call `Oidc.Keys.check(cache, token, audience)`. It returns the verified claims, `Denied` or `Unavailable`. `Oidc.Keys.with_keys(cache, verify)` runs your own check against the current key set, as the example does.

## Verify against a key set you hold

`Oidc.check(token, keys, audience, now)` needs no network and no cache. It takes the compact token, a JWKS document from a trusted source, the exact expected audience and Unix time in seconds. `examples/verify_fixture` uses it on a public, independently signed fixture token. The token and keys are in that file. Its `main`:

```march
  fn main() : () needs IO.Foreign, IO.Console, IO.Process do
    match Oidc.check(assertion(), keys(), "https://forgepm.org", 1797440100) do
    Ok(claims) -> do
      match Oidc.text(claims, "repository_id") do
      Some("12345") -> Authority.must(println("verified repository 12345"))
      _ -> fail()
      end
    end
    Err(_) -> fail()
    end
  end
```

The check accepts a token of at most 12,288 bytes whose header names `RS256` and a `kid`, and whose signature verifies under the one key with that `kid`. The issuer must be `https://token.actions.githubusercontent.com`. The audience must match exactly. The token needs `iat`, `nbf` and `exp`, a lifetime of at most 600 seconds, and at most 30 seconds of clock skew. Read claims with `Oidc.text` and `Oidc.value`.

Replay protection is yours. Use `Oidc.GitHub.assertion_id` and `Oidc.GitHub.expires_at` to remember a token until it expires. The library does not remember tokens.

## Key caching and failure modes

`Oidc.Keys.open(name, source, settings)` opens a cache. Opening the same name and source again shares the keys. Opening it with different settings returns `InvalidSettings`. It is cheap, so you may call it for every request.

`Oidc.Source.github()` pins `https://token.actions.githubusercontent.com/.well-known/jwks`. `Oidc.Source.pinned(issuer, jwks_url)` and `Oidc.Source.discovered(issuer)` build other sources, for use with `Oidc.Keys.with_keys`. `Oidc.Keys.check` applies the GitHub claim rules, and denies a cache for any other issuer.

### Settings and limits

| Setting | Default | Allowed |
|---|---|---|
| Cache lifetime | 900 s | 60 s to 86,400 s |
| Refresh cooldown | 30 s | 10 s to 300 s |
| Response body | 65,536 bytes | fixed |
| Response including headers and framing | 98,304 bytes | fixed |
| Connect timeout / single read timeout | 3 s / 3 s | fixed |
| Deadline for one fetch | 5 s | fixed |
| Deadline for a whole refresh, and for waiting on one | 10 s | fixed |

The lifetime must be longer than the cooldown. `Oidc.Keys.defaults()` gives 900 s and 30 s. The provider's `Cache-Control` header is ignored. The configured lifetime is the whole rule.

A fetched key set replaces the cached one only if it is a JSON object of at most 65,536 bytes, nested at most 8 deep, with at most 64 top-level members and no duplicate members. Its `keys` member must be an array of 1 to 32 entries. A usable RSA key has `kty` `RSA`, `alg` `RS256`, `use` `sig`, `e` `AQAB` and a modulus of 256 to 512 bytes.

Every fetch uses HTTPS and checks the certificate against the system roots. Redirects are never followed. Any status other than 200 is a failure. A destination never comes from a token.

### What happens when

| Situation | Result |
|---|---|
| Valid entry, key found | Verify. No network. |
| No entry, or entry expired | Refresh, then verify once. |
| Valid entry, `UnknownKey` | Refresh, then retry verification once. |
| `UnknownKey`, but a newer entry arrived since this request read the cache | Retry against it without refreshing. |
| `UnknownKey` again after the retry | `Denied` |
| Another request is already refreshing | Wait for it, up to the refresh deadline, then use its result. |
| Refresh needed during the cooldown, none running | `Unavailable` |
| Refresh failed | `Unavailable` for the requests that needed it. A still-valid entry is untouched and keeps serving other requests. |
| Any other verification error | `Denied`, with no refresh |

`Denied` means the token was examined and rejected. `Unavailable` means no decision was possible, and a caller may retry. A malformed token is denied before the cache is touched, so it never causes a fetch.

The cooldown runs from the start of the last refresh, whether it succeeded, failed or never finished. A key that GitHub publishes within 30 seconds of a refresh is `Unavailable` until the cooldown ends. Expired keys are never used. If GitHub is down for longer than the remaining lifetime, verification stops until it returns.

Many requests share one cache. They produce one fetch, on a cold cache and on `UnknownKey` alike.

## GitHub identity and policy

`Oidc.GitHub.identity(claims)` reads the claims of a verified token into an opaque `Identity`. It returns `None` if a required claim is missing or malformed. Only this function builds an `Identity`, so holding one means its token was verified. Accessors read each field: `repository`, `repository_of`, `owner_of`, `workflow_ref`, `ref`, `event_name`, `environment`, `run_id`, `run_attempt`, `sha` and others.

`Oidc.GitHub.repository_id` and `Oidc.GitHub.owner_id` read a canonical decimal ID from 1 to 9,007,199,254,740,991. They return distinct types, so a policy cannot take a repository ID where an owner ID belongs.

A `Policy` has five fields: `repository_id`, `owner_id`, `workflow` (a path such as `.github/workflows/release.yml`), `branch` (such as `main`) and `environment`. `Oidc.GitHub.authorize(policy, identity)` returns a `Run` only if all of these hold:

- The repository ID and the owner ID both match.
- The event is `workflow_dispatch`.
- The ref is `refs/heads/<branch>` and GitHub marked it protected.
- The workflow is the enrolled file on that branch.
- The job is not from a reusable workflow: `job_workflow_ref`, when present, equals `workflow_ref`.
- The environment equals the policy's, and the policy's environment is not empty.

`Oidc.GitHub.audit_fields(run)` returns the repository, `run_id`, `run_attempt` and `sha` of an authorized run, for an audit log.

## What is proved and what is tested

| Proved by March | Exercised by tests |
|---|---|
| Size limits accepted before the native call | RS256 verification in OpenSSL |
| Token time window and replay expiry | JSON and base64 parsing |
| Policy denials | Claims reaching the policy predicate correctly |
| Bounds on configured lifetimes and cooldowns | Refresh election, fetching and framing |

The left column is proved by March's checker. `Oidc.Bounds` and `Oidc.GitHub.Rules` are marked `cap verified`. Their functions carry refinement types that state the property, and the lemmas are functions whose return types state a theorem. A body that breaks its stated type, or a lemma March cannot prove, is an error in `forge test`. `forge check` alone does not catch a broken return type. `forge test` also runs every proved lemma again on 100 random inputs and the boundary values, in the interpreter and in compiled code, and reports `admitted` for each. The right column is ordinary tests. They run examples and cannot cover every input.

Proved, by name:

- Size limits: `valid_sizes` states the exact accepted sizes. `valid_sizes_nonempty` shows that an accepted tuple has a nonempty modulus, message and signature. RS256 verification calls `valid_sizes` before the native call.
- Time window and replay expiry: `valid_window` states the whole window. `replay_expiry_covers_validity` shows that an accepted token is no longer valid at `exp + 30`, so a replay marker that lasts that long covers it.
- Lifetimes and cooldowns: `valid_cache` states the allowed settings. `refresh_ends_before_retry` shows that valid settings give a cooldown of at least the 10-second refresh limit, so a retry never starts while the last refresh may still run.
- Policy denials: `Oidc.GitHub.Rules.permitted` states the whole decision, and `authorize` decides through it. Eight lemmas each show that one failed rule denies the run: `wrong_repository_denied`, `wrong_owner_denied`, `wrong_event_denied`, `wrong_branch_denied`, `unprotected_denied`, `wrong_workflow_denied`, `reusable_workflow_denied` and `wrong_environment_denied`.

Only tested: the native RS256 check, JSON and base64 parsing, that the right claims reach `permitted`, and everything about fetching. Tests of the cache use a scripted fetcher and a manual clock for refresh, cooldowns, rotation, outages and concurrency. Tests of the fetcher use a local TLS server for framing, stalls, slow trickles, oversized bodies, redirects and an untrusted certificate. Fixtures for `Oidc.GitHub` are signed by a committed script with a throwaway key. No private key is committed.

## Known limitations

- **macOS: a key refresh while other requests verify can hang.** On macOS, an HTTPS fetch through March's own TLS runtime can hang when it runs at the same time as RS256 verifications or other fetches. The fetch (in `SSL_CTX_new`) and the verifications all wait forever on one OpenSSL lock, which loses a wakeup when the runtime's preemption signal interrupts it. One fetch with 16 concurrent verifications, 20 rounds per run, hung in 4 of 20 runs at March v0.10.0. So a key refresh while other requests verify tokens can hang that refresh and those requests. Serialising the library's own verifications, which it does, does not prevent this. A fix belongs to March. Your own code that makes TLS connections alongside verifications or other connections is exposed too. CI runs the concurrency tests on Linux only.
- **DNS.** Resolving the host has no deadline, and uses IPv4 addresses only, at both supported March versions. A slow resolver can make a fetch run past its 5 seconds. The request that is doing the refresh is not bounded while it resolves the host. Only requests waiting on that refresh are bounded, by the 10-second limit.
- **Plain HTTP is refused.** There is no development option for a local provider yet.

## Contributing

Use the toolchain named in `.march-version`. To build an app against a local checkout instead of the registry, use a path dependency:

```toml
[deps]
oidc = { path = "../oidc", grant = ["IO.Foreign"] }

[ffi]
dependencies = ["oidc"]
```

Before sending a change, run these with both supported March versions:

```
forge format --check
forge check
forge test
python3 test/https/run.py
python3 test/https/run.py --race --race-one   # Linux only
```

Also run `forge format --check` inside `examples/verify_fixture` and `examples/github_keys`. `.github/scripts/archive.py` builds the release archive. `.github/scripts/check_consumer.py` builds an example against it, as a clean consumer would.

## License

[MIT](LICENSE).
