# prova-jwt

JSON Web Tokens for [Prova](https://github.com/prova-rs/prova). A proof can take a token and show
three things about it:
- **Who signed it:** the issuer's key.
- **That it's still good:** not expired, already valid, meant for this audience.
- **What it says:** its claims match what the proof expects.

It works with any token from any issuer, and it never puts the token into output.

## Use it

Declare it in your project's `prova.toml` (prova 0.30.18 or later), pinned to a released tag:

```toml
[dependencies]
jwt = { git = "https://github.com/prova-rs/prova-jwt", tag = "v1" }
```

`openssl` must be on `PATH`. OpenSSL 3 or later and LibreSSL (macOS's `/usr/bin/openssl`) both
work, and GitHub's runners have it.

## Verify a token

```lua
local jwt = require("jwt")

local claims = jwt.verify(token, {
  issuer   = "https://token.actions.githubusercontent.com", -- keys found by OIDC discovery
  audience = "my-audience",                                   -- required; false skips it
  claims   = { repository = "acme/app", ref = "refs/heads/main" },
})
```

`verify` returns the claims, or raises `jwt: <check>: <detail>` naming the first check that
failed:
- `options`
- `algorithm`
- `no key`
- `signature`
- `expired`
- `not yet valid`
- `issued in the future`
- `issuer`
- `audience`
- `claim <path>`

The keys can come from:
- `issuer` (discovery);
- `jwks_url`;
- `jwks` (a table or JSON text);
- for HS256 only, `secret`.

Defaults:
- `algorithms` defaults to RS256, RS384, RS512, ES256 and ES384.
- `alg: none` is always refused.
- HS256 is never tried against a key set.
- `leeway` is 60 seconds.
- RSA keys under 2048 bits are refused, and so are keys whose `use` isn't `sig`.
- A list in `claims` means "contains each": `{ groups = { "admin" } }` passes when `"admin"` is
  anywhere in `groups`.
- A key set fetched from an issuer is reused for the run. If a token names a `kid` the set lacks,
  the set is fetched once more, so a key the issuer just rotated in still verifies.

`jwt.decode(token)` reads the header and claims without verifying anything.

## GitHub Actions: prove the run is what it claims

With `permissions: id-token: write`, a proof running in CI can fetch its own run's token and check
what GitHub says about it:

```lua
local tok = jwt.github_actions("my-audience")   -- masked in the job log before it is returned
jwt.verify(tok, {
  issuer   = "https://token.actions.githubusercontent.com",
  audience = "my-audience",
  claims   = { repository = os.getenv("GITHUB_REPOSITORY"), sha = os.getenv("GITHUB_SHA") },
})
```

## Kubernetes: a ServiceAccount token from the expected cluster

A cluster's signing keys sit behind the API server's own authentication. So fetch them with the
context's credentials, pin the key by its thumbprint, and pass the set in:

```lua
local raw = shell.run({ "kubectl", "--context", ctx, "get", "--raw", "/openid/v1/jwks" },
  { timeout = "30s", check = true }).stdout
local set = json.decode(raw)
local pinned = false
for _, k in ipairs(set.keys) do pinned = pinned or jwt.thumbprint(k) == PINNED end
assert(pinned, "not the expected cluster")
jwt.verify(token, { jwks = set, audience = false,
  claims = { sub = "system:serviceaccount:kube-system:node-joiner" } })
```

## Stand in for an issuer

`jwt.keypair(alg)` makes a throwaway key, and `jwt.sign(claims, { key })` signs with it. Serve
`keypair.jwks` from an `http.mock`, and the code under test sees a real issuer.
`jwt.thumbprint(jwk)` gives the RFC 7638 thumbprint.

## Secrecy

The package keeps tokens out of output itself, whatever the prova version:
- No error carries a token or a signature.
- Tokens, private keys and secrets never go into `openssl`'s argv. They travel through stdin, or
  through files in a temporary directory that is removed afterwards.
- `github_actions` writes `::add-mask::` for the token before returning it.

## The spec

`docs/design/contract.md` is the spec. Every claim in it is proven in `proofs/`:
- **Offline**, against throwaway keys and `http.mock` issuers.
- **Live**, against GitHub's issuer. The live token proof runs only in GitHub Actions.
