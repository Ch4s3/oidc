# OIDC for March

Verify GitHub Actions identity tokens in a native March application. OIDC checks the compact RS256 signature with OpenSSL, matches the issuer and audience, and validates the assertion's time window. Authenticated claims are represented by an opaque type.

## Local installation

```toml
[deps]
oidc = { path = "../oidc", grant = ["IO.Foreign"] }

[ffi]
dependencies = ["oidc"]
```

Build with the toolchain in `.march-version`. Consumers need OpenSSL 3 and explicitly grant `IO.Foreign` where they call the verifier.

## Verification

`Oidc.check(token, jwks, audience, now)` takes the compact token, a JWKS document obtained from a trusted source, the exact expected audience, and Unix time in seconds. Use `Oidc.text` or `Oidc.value` to read authenticated claims.

Use the [GitHub Actions issuer's JWKS](https://token.actions.githubusercontent.com/.well-known/jwks) for this profile. A caller that caches keys can refresh the trusted key set and retry once when verification returns `UnknownKey`. Fetch keys only from the configured provider endpoint.

The application handles key fetching, replay protection, and authorization based on the authenticated claims. The current profile supports GitHub Actions assertions. Browser login and other issuer profiles can build on the same signature boundary later.

## Tests

Run `forge check` and `forge test` with the pinned toolchain. The tests use a public, independently signed fixture. They exercise signature verification, audience and expiry checks, key selection, and rejection of duplicate claims.

## License

[MIT](LICENSE).
