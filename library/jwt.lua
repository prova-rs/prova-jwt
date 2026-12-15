---@meta jwt
--- prova-jwt: verify a JWT from any issuer and assert its claims. Editor-only type stub for
--- `require("jwt")`; keep it in sync with init.lua's public API.

---@class jwt.JWK
---@field kty "RSA"|"EC"
---@field kid? string
---@field alg? string
---@field use? string
---@field n? string     RSA modulus, base64url
---@field e? string     RSA exponent, base64url
---@field crv? "P-256"|"P-384"
---@field x? string     EC coordinate, base64url
---@field y? string     EC coordinate, base64url

---@class jwt.JWKS
---@field keys jwt.JWK[]

---@class jwt.Decoded
---@field header table
---@field claims table
---@field signing_input string   the first two segments, as signed
---@field signature string       the signature bytes

---@class jwt.Keypair
---@field alg "RS256"|"RS384"|"RS512"|"ES256"|"ES384"
---@field private_pem string     a throwaway private key, for jwt.sign
---@field jwk jwt.JWK            the public key; its kid is its RFC 7638 thumbprint
---@field jwks jwt.JWKS          the public key as a one-key set

---@class jwt.SignOpts
---@field key? jwt.Keypair       sign with this key; or
---@field secret? string         sign HS256 with this secret
---@field header? table          header fields to add or override; a field set to false is left out

---@class jwt.VerifyOpts
---@field audience string|string[]|false   required: any of these must be in the token's aud; false skips the check
---@field jwks? jwt.JWKS|string  the keys, as a table or JSON text
---@field jwks_url? string       fetch the keys from here (once per run)
---@field issuer? string         check iss; given alone, find the keys by OIDC discovery
---@field secret? string         verify HS256 with this secret (never with a key set)
---@field claims? table          a shape the claims must match; a list means "contains each"
---@field algorithms? string[]   allowed algorithms (default RS256, RS384, RS512, ES256, ES384)
---@field leeway? integer        seconds of clock skew allowed on exp, nbf and iat (default 60)
---@field timeout? string        HTTP timeout for discovery and key fetches (default "30s")

---@class jwt
---@field timeouts { openssl: string, http: string }
local jwt = {}

--- The header and claims of `token`, read without verifying anything. A malformed token raises
--- `jwt: malformed`.
---@param token string
---@return jwt.Decoded
function jwt.decode(token) end

--- Verify `token` and return its claims. Raises `jwt: <check>: <detail>` on the first failed
--- check: options, algorithm, no key, signature, expired, not yet valid, issued in the future,
--- issuer, audience, claim <path>, or key (an RSA key under 2048 bits). No error carries the token.
--- A fetched key set lacking the token's kid is fetched once more, so a rotated key verifies.
---@param token string
---@param opts jwt.VerifyOpts
---@return table claims
function jwt.verify(token, opts) end

--- The key set an issuer publishes, found through `<issuer>/.well-known/openid-configuration`,
--- whose `issuer` must equal `issuer` exactly. Cached per run; `refresh` fetches it again.
---@param issuer string
---@param opts? { timeout?: string, refresh?: boolean }
---@return jwt.JWKS
function jwt.keys(issuer, opts) end

--- The RFC 7638 SHA-256 thumbprint of a public RSA or EC JWK, base64url. Pin a key by this, not
--- by its issuer-chosen kid.
---@param jwk jwt.JWK
---@return string
function jwt.thumbprint(jwk) end

--- A throwaway keypair, made by openssl, for tests that stand in for an issuer.
---@param alg "RS256"|"RS384"|"RS512"|"ES256"|"ES384"
---@param opts? { bits?: integer }   RSA key size, at least 1024 (default 2048)
---@return jwt.Keypair
function jwt.keypair(alg) end

--- Sign `claims` with a keypair from jwt.keypair, or with a shared secret (HS256).
---@param claims table
---@param opts jwt.SignOpts
---@return string token
function jwt.sign(claims, opts) end

--- This GitHub Actions run's OIDC token for `audience`. Needs `permissions: id-token: write`.
--- Writes `::add-mask::<token>` before returning it, so the job log hides it.
---@param audience string
---@return string token
function jwt.github_actions(audience) end

return jwt
