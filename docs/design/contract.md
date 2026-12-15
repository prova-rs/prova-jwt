# Contract

This document states what `prova-jwt` guarantees to the projects that depend on it. It is the
package's spec.

Each normative statement carries a `<!-- claim: id -->` anchor. A proof in `proofs/` names the claims
it proves with `covers`. `prova attest` fails on a claim that no passing proof covers, and `prova
specs backfill` fails on a proof that no claim backs.

## What is proven where

The package verifies JSON Web Tokens: their signature against an issuer's keys, their time claims,
issuer and audience, and any claims the caller expects.

- `proofs/scripted.prova.lua` proves almost every claim, and needs nothing but `openssl`. It makes
  throwaway keys, signs its own tokens, and stands up issuers with `http.mock`.
- `proofs/live.prova.lua` proves two claims against GitHub:
  - `live-github-issuer` needs the network.
  - `live-actions-token` runs only inside GitHub Actions with `id-token: write`, and skips
    everywhere else.

Asymmetric crypto runs in the `openssl` CLI. OpenSSL 3 and LibreSSL (macOS's `/usr/bin/openssl`)
both work.

## The namespace

<!-- claim: namespace -->
`require("jwt")` returns a table with `decode`, `verify`, `keys`, `thumbprint`, `keypair`, `sign`
and `github_actions`.

## Reading a token

<!-- claim: decode -->
`decode(token)` returns `{ header, claims, signing_input, signature }` without verifying anything.
A token that isn't three base64url segments, or whose header or claims aren't a JSON object,
raises `jwt: malformed`, and the message doesn't carry the token.

## Keys and signing

<!-- claim: thumbprint -->
`thumbprint(jwk)` is the RFC 7638 SHA-256 thumbprint of an RSA or EC public JWK, base64url-encoded.
A consumer pins a key by its content this way, rather than by the issuer-chosen `kid`.

<!-- claim: keypair-sign -->
`keypair(alg)` makes a throwaway key for RS256, RS384, RS512, ES256 or ES384. It returns `{ alg,
private_pem, jwk, jwks }`, and the JWK's `kid` is its thumbprint. `keypair(alg, { bits })` sets an
RSA key's size: at least 1024, and 2048 by default. `sign(claims, { key })` signs
with it, and `sign(claims, { secret })` signs HS256. Every token `sign` makes verifies against its
key, whatever the key's integers look like.

## Verifying

`verify(token, opts)` returns the token's claims, or raises `jwt: <check>: <detail>` naming the
first check that failed.

<!-- claim: options -->
`audience` is required, and `audience = false` skips the audience check explicitly. It takes
exactly one key source:
- `jwks`, as a table or JSON text;
- `jwks_url`;
- `issuer` alone, which means discovery;
- `secret`.

`issuer` may also accompany `jwks` or `jwks_url` to check `iss`. An unknown option, a missing
audience, no key source, or `secret` together with a key set raises `jwt: options`.

<!-- claim: signature -->
A token whose payload or header was changed after signing, or which another key signed, raises
`jwt: signature`.

<!-- claim: alg-none -->
`alg: none` is never accepted, in any letter case, with or without a signature.

<!-- claim: alg-agrees-with-key -->
The algorithm must fit the key that verifies it:
- RS\* needs an RSA key.
- ES256 needs a P-256 key, and ES384 a P-384 key.
- If the JWK carries `alg`, the token's `alg` must equal it.
- The algorithm must be in `algorithms`, which defaults to RS256, RS384, RS512, ES256 and ES384.

A header that names an algorithm its key doesn't fit raises `jwt: algorithm`.

<!-- claim: hs-secret-only -->
HS256 verifies only against a `secret` passed explicitly. Against a key set it raises `jwt:
algorithm`. That holds even when the token is signed with the issuer's public key as the secret,
and even when the set holds an `oct` key and `algorithms` allows HS256.

<!-- claim: key-selection -->
A `kid` in the header picks that key from the set. Without one, every key that fits the algorithm
is tried. A key whose `use` isn't `sig` is never used, and a set with no fitting key raises `jwt: no
key`. When a fetched set (`issuer` or `jwks_url`) lacks the token's `kid`, the set is fetched once
more, so a key the issuer rotated in after the first fetch still verifies.

<!-- claim: time-claims -->
`exp` is required: a token without one raises `jwt: expired`. It also raises `jwt: expired` once
`exp` plus `leeway` has passed. It raises `jwt: not yet valid` while `nbf` is more than `leeway`
ahead, and `jwt: issued in the future` when `iat` is. `leeway` is 60 seconds by default.

<!-- claim: issuer -->
With `issuer` given, a token whose `iss` differs raises `jwt: issuer`.

<!-- claim: audience -->
The audience check passes when any expected audience is among the token's `aud`, which may be a
string or a list. Otherwise it raises `jwt: audience`.

<!-- claim: claims-shape -->
`claims` is matched as a shape. Every key it names must be present and equal, nested tables match
recursively, and claims it doesn't name are ignored. A list means "contains each": every item it
names must be somewhere in the claim, in any order, and a single value counts as a one-item list. A miss raises `jwt: claim <path>: missing` or
`jwt: claim <path>: expected X, got Y`.

<!-- claim: rsa-key-size -->
An RSA key under 2048 bits never verifies. It is skipped as a candidate, so a set with a legacy
weak key beside a strong one still verifies tokens the strong key signed. `jwt: key` is raised only
when every fitting key is weak, or when the `kid` names a weak one.

## Where keys come from

<!-- claim: discovery -->
`keys(issuer)` fetches `<issuer>/.well-known/openid-configuration` and then its `jwks_uri`, and
returns the set. `verify` with `issuer` alone does the same. A non-200 answer, a document whose
`issuer` isn't exactly the issuer asked (OIDC Discovery §4.3), or one without `jwks_uri` raises
`jwt: discovery` naming the URL.

<!-- claim: jwks-sources -->
`jwks_url` is fetched. A `jwks` given as JSON text works the same as a table. A fetched set is
reused for the rest of the run.

## Secrecy

<!-- claim: no-token-in-errors -->
No error `verify` or `decode` raises carries the token or its signature.

<!-- claim: no-secret-in-argv -->
Tokens, private keys and secrets never appear in `openssl`'s argv. They reach it through stdin or
files in a temporary directory that is removed afterwards.

## GitHub Actions

<!-- claim: github-actions -->
`github_actions(audience)` fetches the current run's OIDC token for `audience`, using
`ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`. Before returning it, it
writes `::add-mask::<token>` to stdout, so the job log hides it. Outside Actions, or without
`id-token: write`, it raises `jwt: github_actions` saying so.

<!-- claim: live-github-issuer -->
GitHub's issuer, `https://token.actions.githubusercontent.com`, is found by discovery, and every key
it publishes converts into a public key openssl reads.

<!-- claim: live-actions-token -->
In CI, this run's own token verifies against GitHub's issuer, and names this repository and
commit.
