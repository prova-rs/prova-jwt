-- prova-jwt: verify a JWT from any issuer and assert its claims, without the token ever reaching
-- output. Asymmetric crypto runs in the `openssl` CLI (OpenSSL 3 or LibreSSL); HS256 uses prova's
-- hash.hmac_sha256. docs/design/contract.md is the spec; each claim is proven in proofs/.
--
--   local jwt = require("jwt")
--   local claims = jwt.verify(token, { issuer = "https://token.actions.githubusercontent.com",
--     audience = "my-audience", claims = { repository = "acme/app" } })

local M = {}

M.timeouts = { openssl = "30s", http = "30s" }

local ALGS = {
	RS256 = { kty = "RSA", digest = "sha256" },
	RS384 = { kty = "RSA", digest = "sha384" },
	RS512 = { kty = "RSA", digest = "sha512" },
	ES256 = { kty = "EC", crv = "P-256", digest = "sha256", size = 32, curve = "prime256v1" },
	ES384 = { kty = "EC", crv = "P-384", digest = "sha384", size = 48, curve = "secp384r1" },
	HS256 = { kty = "oct" },
}
local DEFAULT_ALGS = { "RS256", "RS384", "RS512", "ES256", "ES384" }
local VERIFY_OPTS = { jwks = true, jwks_url = true, issuer = true, secret = true, audience = true,
	claims = true, algorithms = true, leeway = true, timeout = true }

-- DER encodings of the object identifiers a public key names.
local OID = {
	rsa = "\6\9\42\134\72\134\247\13\1\1\1",   -- 1.2.840.113549.1.1.1
	ec = "\6\7\42\134\72\206\61\2\1",           -- 1.2.840.10045.2.1
	["P-256"] = "\6\8\42\134\72\206\61\3\1\7",  -- 1.2.840.10045.3.1.7
	["P-384"] = "\6\5\43\129\4\0\34",           -- 1.3.132.0.34
}
local CURVE_SIZE = { ["P-256"] = 32, ["P-384"] = 48 }

-- Failure messages name the check and never carry a token, a key or a secret.
local function fail(check, detail)
	error("jwt: " .. check .. (detail and (": " .. detail) or ""), 0)
end

local function show(v)
	if type(v) == "table" then
		local ok, s = pcall(json.encode, v)
		return ok and s or "a table"
	end
	return tostring(v)
end

---------------------------------------------------------------------------------------------------
-- Bytes

local function b64url_encode(bytes)
	return (base64.encode(bytes):gsub("%+", "-"):gsub("/", "_"):gsub("=+$", ""))
end

local function b64url_decode(s)
	if type(s) ~= "string" or s:find("[^%w%-_]") then return nil end
	if #s % 4 == 1 then return nil end
	local std = s:gsub("%-", "+"):gsub("_", "/")
	local ok, out = pcall(base64.decode, std .. string.rep("=", (4 - #std % 4) % 4))
	return ok and out or nil
end

local function hex_to_bytes(hex)
	return (hex:gsub("..", function(h) return string.char(tonumber(h, 16)) end))
end

local function same(a, b)
	if #a ~= #b then return false end
	local diff = 0
	for i = 1, #a do diff = diff | (a:byte(i) ~ b:byte(i)) end
	return diff == 0
end

local function urlencode(s)
	return (s:gsub("[^%w%-%._~]", function(c) return string.format("%%%02X", c:byte()) end))
end

---------------------------------------------------------------------------------------------------
-- DER: just enough to write a SubjectPublicKeyInfo and an ECDSA signature, and read them back.

local function der_len(n)
	if n < 128 then return string.char(n) end
	local s = ""
	while n > 0 do
		s = string.char(n % 256) .. s
		n = n // 256
	end
	return string.char(0x80 + #s) .. s
end

local function tlv(tag, body)
	return string.char(tag) .. der_len(#body) .. body
end

local function der_int(bytes)
	bytes = bytes:gsub("^\0+", "")
	if bytes == "" then bytes = "\0" end
	if bytes:byte(1) >= 0x80 then bytes = "\0" .. bytes end
	return tlv(0x02, bytes)
end

-- Reads one TLV at `i`: its tag, its content, and the index after it.
local function der_read(s, i)
	local tag, len = s:byte(i), s:byte(i + 1)
	if not tag or not len then fail("key", "truncated DER") end
	local j = i + 2
	if len >= 0x80 then
		local n = len - 0x80
		len = 0
		for _ = 1, n do
			len = len * 256 + (s:byte(j) or 0)
			j = j + 1
		end
	end
	if j + len - 1 > #s then fail("key", "truncated DER") end
	return tag, s:sub(j, j + len - 1), j + len
end

local function der_children(content)
	local out, i = {}, 1
	while i <= #content do
		local tag, body, nxt = der_read(content, i)
		out[#out + 1] = { tag = tag, body = body, raw = content:sub(i, nxt - 1) }
		i = nxt
	end
	return out
end

local function unsigned(bytes)
	local s = bytes:gsub("^\0+", "")
	return s == "" and "\0" or s
end

local function left_pad(bytes, size)
	bytes = unsigned(bytes)
	if #bytes > size then fail("signature", "an ECDSA integer is longer than the curve") end
	return string.rep("\0", size - #bytes) .. bytes
end

local function es_raw_to_der(raw, size)
	return tlv(0x30, der_int(raw:sub(1, size)) .. der_int(raw:sub(size + 1)))
end

local function es_der_to_raw(der, size)
	local _, seq = der_read(der, 1)
	local parts = der_children(seq)
	return left_pad(parts[1].body, size) .. left_pad(parts[2].body, size)
end

local function field(jwk, name)
	local v = jwk[name]
	local bytes = type(v) == "string" and b64url_decode(v)
	if not bytes or bytes == "" then fail("key", string.format("the %s key has no valid %q", tostring(jwk.kty), name)) end
	return bytes
end

local function spki(jwk)
	if jwk.kty == "RSA" then
		local key = tlv(0x30, der_int(field(jwk, "n")) .. der_int(field(jwk, "e")))
		return tlv(0x30, tlv(0x30, OID.rsa .. "\5\0") .. tlv(0x03, "\0" .. key))
	elseif jwk.kty == "EC" then
		local size = CURVE_SIZE[jwk.crv]
		if not size then fail("key", "unsupported curve " .. tostring(jwk.crv)) end
		local x, y = field(jwk, "x"), field(jwk, "y")
		if #x ~= size or #y ~= size then fail("key", "an EC coordinate is not " .. size .. " bytes") end
		return tlv(0x30, tlv(0x30, OID.ec .. OID[jwk.crv]) .. tlv(0x03, "\0\4" .. x .. y))
	end
	fail("key", "unsupported key type " .. tostring(jwk.kty))
end

local function jwk_to_pem(jwk)
	local b64 = base64.encode(spki(jwk))
	local lines = {}
	for i = 1, #b64, 64 do lines[#lines + 1] = b64:sub(i, i + 63) end
	return "-----BEGIN PUBLIC KEY-----\n" .. table.concat(lines, "\n") .. "\n-----END PUBLIC KEY-----\n"
end

local function spki_to_jwk(der)
	local _, outer = der_read(der, 1)
	local parts = der_children(outer)
	local alg = der_children(parts[1].body)
	local bits = parts[2].body:sub(2)
	if alg[1].raw == OID.rsa then
		local _, seq = der_read(bits, 1)
		local nums = der_children(seq)
		return { kty = "RSA", n = b64url_encode(unsigned(nums[1].body)), e = b64url_encode(unsigned(nums[2].body)) }
	end
	for crv, oid in pairs(OID) do
		if CURVE_SIZE[crv] and alg[2] and alg[2].raw == oid then
			local size = CURVE_SIZE[crv]
			return { kty = "EC", crv = crv, x = b64url_encode(bits:sub(2, 1 + size)), y = b64url_encode(bits:sub(2 + size, 1 + 2 * size)) }
		end
	end
	fail("key", "openssl produced a key of an unsupported type")
end

---------------------------------------------------------------------------------------------------
-- openssl. Keys and signatures reach it as files in a fresh temp dir, the signing input on stdin;
-- nothing secret is ever in its argv. Binary crosses the UTF-8-only fs.write as base64 text.

local function in_tempdir(files, fn)
	local dir = fs.tempdir()
	local ok, a = pcall(function()
		for name, text in pairs(files or {}) do fs.write(dir .. "/" .. name, text) end
		return fn(dir)
	end)
	pcall(fs.remove_all, dir)
	if not ok then error(a, 0) end
	return a
end

local function openssl(args, stdin)
	local argv = { "openssl" }
	for _, a in ipairs(args) do argv[#argv + 1] = a end
	return shell.run(argv, { timeout = M.timeouts.openssl, stdin = stdin })
end

local function openssl_ok(args, stdin, what)
	local res = openssl(args, stdin)
	if not res:ok() then fail("openssl", what .. ": " .. (((res.stderr or "") .. (res.stdout or "")):match("[^\n]+") or "exit " .. tostring(res.code))) end
	return res.stdout
end

local function read_b64(dir, name, what)
	local out = openssl_ok({ "base64", "-A", "-in", dir .. "/" .. name }, nil, what)
	return base64.decode((out:gsub("%s", "")))
end

---------------------------------------------------------------------------------------------------
-- Public API

--- The header and claims of `token`, read without verifying anything.
function M.decode(token)
	if type(token) ~= "string" then fail("malformed", "a token is a string") end
	local h, p, s = token:match("^([^.]*)%.([^.]*)%.([^.]*)$")
	if not h or h == "" or p == "" then fail("malformed", "a JWT is three base64url segments joined by dots") end
	local hb, pb, sb = b64url_decode(h), b64url_decode(p), b64url_decode(s)
	if not hb or not pb or not sb then fail("malformed", "a segment is not base64url") end
	local okh, header = pcall(json.decode, hb)
	if not okh or type(header) ~= "table" or header[1] ~= nil then fail("malformed", "the header is not a JSON object") end
	local okc, claims = pcall(json.decode, pb)
	if not okc or type(claims) ~= "table" or claims[1] ~= nil then fail("malformed", "the claims are not a JSON object") end
	return { header = header, claims = claims, signing_input = h .. "." .. p, signature = sb }
end

--- The RFC 7638 SHA-256 thumbprint of a public JWK, base64url.
function M.thumbprint(jwk)
	if type(jwk) ~= "table" then fail("thumbprint", "a JWK is a table") end
	local s
	if jwk.kty == "RSA" then
		field(jwk, "e"); field(jwk, "n")
		s = string.format('{"e":"%s","kty":"RSA","n":"%s"}', jwk.e, jwk.n)
	elseif jwk.kty == "EC" then
		field(jwk, "x"); field(jwk, "y")
		if not CURVE_SIZE[jwk.crv] then fail("thumbprint", "unsupported curve " .. tostring(jwk.crv)) end
		s = string.format('{"crv":"%s","kty":"EC","x":"%s","y":"%s"}', jwk.crv, jwk.x, jwk.y)
	else
		fail("thumbprint", "unsupported key type " .. tostring(jwk.kty))
	end
	return b64url_encode(hex_to_bytes(hash.sha256(s)))
end

--- A throwaway keypair for `alg`: { alg, private_pem, jwk, jwks }. The JWK's kid is its thumbprint.
--- opts.bits sets an RSA key's size (default 2048).
function M.keypair(alg, opts)
	local spec = ALGS[alg]
	if not spec or spec.kty == "oct" then fail("keypair", "alg is one of RS256, RS384, RS512, ES256, ES384") end
	local bits = opts and opts.bits or 2048
	if spec.kty ~= "RSA" and opts and opts.bits then fail("keypair", "bits applies to RSA keys only") end
	if math.type(bits) ~= "integer" or bits < 1024 then fail("keypair", "bits is an integer of at least 1024") end
	return in_tempdir(nil, function(dir)
		local priv = dir .. "/priv.pem"
		if spec.kty == "RSA" then
			openssl_ok({ "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:" .. bits, "-out", priv }, nil, "generating an RSA key")
		else
			openssl_ok({ "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" .. spec.curve,
				"-pkeyopt", "ec_param_enc:named_curve", "-out", priv }, nil, "generating an EC key")
		end
		openssl_ok({ "pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", dir .. "/pub.der" }, nil, "exporting the public key")
		local jwk = spki_to_jwk(read_b64(dir, "pub.der", "reading the public key"))
		jwk.kid, jwk.alg, jwk.use = M.thumbprint(jwk), alg, "sig"
		return { alg = alg, private_pem = fs.read(priv), jwk = jwk, jwks = { keys = { jwk } } }
	end)
end

--- Sign `claims` with a keypair from jwt.keypair, or with a shared secret (HS256).
function M.sign(claims, opts)
	if type(claims) ~= "table" then fail("sign", "claims are a table") end
	opts = opts or {}
	local key, secret = opts.key, opts.secret
	if (key == nil) == (secret == nil) then fail("sign", "give key (from jwt.keypair) or secret, not both") end
	local alg = secret and "HS256" or key.alg
	local header = { alg = alg, typ = "JWT", kid = key and key.jwk.kid or nil }
	for k, v in pairs(opts.header or {}) do
		if v == false then header[k] = nil else header[k] = v end
	end
	local input = b64url_encode(json.encode(header)) .. "." .. b64url_encode(json.encode(claims))
	local sig
	if secret then
		sig = hex_to_bytes(hash.hmac_sha256(secret, input))
	else
		local spec = ALGS[key.alg]
		sig = in_tempdir({ ["priv.pem"] = key.private_pem }, function(dir)
			openssl_ok({ "dgst", "-" .. spec.digest, "-sign", dir .. "/priv.pem", "-out", dir .. "/sig.bin" }, input, "signing")
			return read_b64(dir, "sig.bin", "reading the signature")
		end)
		if spec.kty == "EC" then sig = es_der_to_raw(sig, spec.size) end
	end
	return input .. "." .. b64url_encode(sig)
end

local key_cache = {}

local function fetch_json(url, timeout, check)
	local res = http.get(url, { timeout = timeout or M.timeouts.http })
	if res.status ~= 200 then fail(check, string.format("%s answered %d", url, res.status)) end
	local ok, body = pcall(json.decode, res.body)
	if not ok or type(body) ~= "table" then fail(check, url .. " answered no JSON object") end
	return body
end

local function as_jwks(v, where)
	if type(v) == "string" then
		local ok, decoded = pcall(json.decode, v)
		if not ok then fail("keys", where .. " is not JSON") end
		v = decoded
	end
	if type(v) ~= "table" or type(v.keys) ~= "table" then fail("keys", where .. " is not a JWKS ({ keys = [...] })") end
	return v
end

local function jwks_at(url, timeout, refresh)
	if refresh then key_cache[url] = nil end
	if not key_cache[url] then key_cache[url] = as_jwks(fetch_json(url, timeout, "keys"), url) end
	return key_cache[url]
end

--- The JWKS an issuer publishes, found by OIDC discovery. opts.refresh fetches it again.
function M.keys(issuer, opts)
	if type(issuer) ~= "string" or not issuer:match("^https?://") then fail("discovery", "an issuer is an http(s) URL") end
	local timeout = opts and opts.timeout
	local url = issuer:gsub("/+$", "") .. "/.well-known/openid-configuration"
	local conf = fetch_json(url, timeout, "discovery")
	if conf.issuer ~= issuer then
		fail("discovery", string.format("%s names issuer %s, not %s", url, show(conf.issuer), issuer))
	end
	if type(conf.jwks_uri) ~= "string" then fail("discovery", url .. " names no jwks_uri") end
	return jwks_at(conf.jwks_uri, timeout, opts and opts.refresh)
end

local function candidates(jwks, kid, alg, spec)
	local fits, named = {}, nil
	for _, k in ipairs(jwks.keys) do
		if type(k) == "table" and (kid == nil or k.kid == kid) then
			if kid ~= nil then named = k end
			local usable = k.use == nil or k.use == "sig"
			local kind = k.kty == spec.kty and (spec.crv == nil or k.crv == spec.crv)
			if usable and kind and (k.alg == nil or k.alg == alg) then fits[#fits + 1] = k end
		end
	end
	if #fits == 0 then
		if named and named.use ~= nil and named.use ~= "sig" then
			fail("no key", string.format("key %s is for %s, not signatures", tostring(kid), tostring(named.use)))
		end
		if named then
			fail("algorithm", string.format("%s does not fit key %s (%s%s)", alg, tostring(kid), tostring(named.kty),
				named.alg and (", " .. named.alg) or ""))
		end
		fail("no key", kid and ("no key with kid " .. tostring(kid)) or ("no key fits " .. alg))
	end
	return fits
end

local MIN_RSA_BITS = 2048

local function rsa_bits(jwk)
	local n = unsigned(field(jwk, "n"))
	local top, lead = n:byte(1), 0
	while top < 0x80 and lead < 8 do
		top = top * 2
		lead = lead + 1
	end
	return #n * 8 - lead
end

local function has_kid(jwks, kid)
	for _, k in ipairs(jwks.keys) do
		if type(k) == "table" and k.kid == kid then return true end
	end
	return false
end

local function verifies(jwk, spec, t)
	local sig = t.signature
	if spec.kty == "EC" then
		if #sig ~= 2 * spec.size then return false end
		sig = es_raw_to_der(sig, spec.size)
	end
	return in_tempdir({ ["pub.pem"] = jwk_to_pem(jwk), ["sig.b64"] = base64.encode(sig) }, function(dir)
		openssl_ok({ "base64", "-d", "-A", "-in", dir .. "/sig.b64", "-out", dir .. "/sig.bin" }, nil, "decoding the signature")
		local res = openssl({ "dgst", "-" .. spec.digest, "-verify", dir .. "/pub.pem", "-signature", dir .. "/sig.bin" }, t.signing_input)
		if res.code == 127 then fail("openssl", "openssl is not on PATH") end
		-- Any other failure is a signature that does not verify: openssl's wording differs by build.
		return res:ok()
	end)
end

local function list(v)
	if type(v) == "table" then return v end
	return { v }
end

local match

-- A list in `claims` means "contains each": every wanted item is somewhere in the claim's list.
local function contains_each(name, want, got)
	local items = type(got) == "table" and got or { got }
	for _, w in ipairs(want) do
		local found = false
		for _, g in ipairs(items) do
			if type(w) == "table" then
				found = pcall(match, name, w, g)
			else
				found = g == w
			end
			if found then break end
		end
		if not found then fail("claim " .. name, "missing " .. show(w) .. " in " .. show(got)) end
	end
end

function match(path, want, got)
	for k, v in pairs(want) do
		local name = path == "" and tostring(k) or (path .. "." .. tostring(k))
		local g = type(got) == "table" and got[k] or nil
		if g == nil then fail("claim " .. name, "missing") end
		if type(v) == "table" and #v > 0 then
			contains_each(name, v, g)
		elseif type(v) == "table" then
			if type(g) ~= "table" then fail("claim " .. name, "expected " .. show(v) .. ", got " .. show(g)) end
			match(name, v, g)
		elseif g ~= v then
			fail("claim " .. name, "expected " .. show(v) .. ", got " .. show(g))
		end
	end
end

--- Verify `token` and return its claims; raises `jwt: <check>: <detail>` on the first failed check.
function M.verify(token, opts)
	local t = M.decode(token)
	if type(opts) ~= "table" then fail("options", "verify takes an options table") end
	for k in pairs(opts) do
		if not VERIFY_OPTS[k] then fail("options", "unknown option " .. tostring(k)) end
	end
	if opts.audience == nil then fail("options", "audience is required; pass audience = false to skip the check") end
	if opts.secret ~= nil and (opts.jwks ~= nil or opts.jwks_url ~= nil) then
		fail("options", "secret and a key set are exclusive")
	end
	if opts.jwks ~= nil and opts.jwks_url ~= nil then fail("options", "give jwks or jwks_url, not both") end
	if opts.secret == nil and opts.jwks == nil and opts.jwks_url == nil and opts.issuer == nil then
		fail("options", "no key source: give jwks, jwks_url, issuer or secret")
	end

	local alg = t.header.alg
	if type(alg) ~= "string" or alg:lower() == "none" then fail("algorithm", "alg none is never accepted") end
	if opts.secret ~= nil then
		if alg ~= "HS256" then fail("algorithm", alg .. " is not verified with a shared secret; only HS256 is") end
		if type(opts.secret) ~= "string" or opts.secret == "" then fail("options", "secret is a non-empty string") end
		if not same(hex_to_bytes(hash.hmac_sha256(opts.secret, t.signing_input)), t.signature) then
			fail("signature", "it does not verify with the secret")
		end
	else
		local allowed = {}
		for _, a in ipairs(opts.algorithms or DEFAULT_ALGS) do allowed[a] = true end
		local spec = ALGS[alg]
		if not spec then fail("algorithm", alg .. " is not supported") end
		if spec.kty == "oct" then fail("algorithm", alg .. " is only verified with an explicit secret, never a key set") end
		if not allowed[alg] then fail("algorithm", alg .. " is not in the allowed algorithms") end
		local function load(refresh)
			if opts.jwks ~= nil then return as_jwks(opts.jwks, "jwks"), false end
			if opts.jwks_url ~= nil then return jwks_at(opts.jwks_url, opts.timeout, refresh), true end
			return M.keys(opts.issuer, { timeout = opts.timeout, refresh = refresh }), true
		end
		local jwks, fetched = load(false)
		-- An issuer that rotated since the set was fetched names a kid it does not have yet: fetch once more.
		if fetched and t.header.kid ~= nil and not has_kid(jwks, t.header.kid) then jwks = load(true) end
		-- A weak RSA key is skipped, not fatal: a set may still carry a legacy key beside a strong one.
		local ok, weak, tried = false, nil, 0
		for _, k in ipairs(candidates(jwks, t.header.kid, alg, spec)) do
			if k.kty == "RSA" and rsa_bits(k) < MIN_RSA_BITS then
				weak = weak or k
			else
				tried = tried + 1
				if verifies(k, spec, t) then
					ok = true
					break
				end
			end
		end
		if not ok and tried == 0 and weak then
			fail("key", string.format("RSA key %s is %d bits; at least %d are required", tostring(weak.kid), rsa_bits(weak), MIN_RSA_BITS))
		end
		if not ok then fail("signature", "it does not verify with the issuer's key") end
	end

	local c, now, leeway = t.claims, os.time(), opts.leeway or 60
	if type(c.exp) ~= "number" then fail("expired", "the token has no exp") end
	if now > c.exp + leeway then fail("expired", string.format("exp was %ds ago", now - c.exp)) end
	if c.nbf ~= nil and (type(c.nbf) ~= "number" or c.nbf > now + leeway) then
		fail("not yet valid", string.format("nbf is %s", type(c.nbf) == "number" and ((c.nbf - now) .. "s from now") or show(c.nbf)))
	end
	if c.iat ~= nil and (type(c.iat) ~= "number" or c.iat > now + leeway) then
		fail("issued in the future", string.format("iat is %s", type(c.iat) == "number" and ((c.iat - now) .. "s from now") or show(c.iat)))
	end
	if opts.issuer ~= nil and c.iss ~= opts.issuer then
		fail("issuer", "expected " .. show(opts.issuer) .. ", got " .. show(c.iss))
	end
	if opts.audience ~= false then
		local have = {}
		for _, a in ipairs(list(c.aud)) do have[a] = true end
		local found = false
		for _, a in ipairs(list(opts.audience)) do
			if have[a] then found = true end
		end
		if not found then fail("audience", "expected " .. show(opts.audience) .. ", got " .. show(c.aud)) end
	end
	if opts.claims ~= nil then match("", opts.claims, c) end
	return c
end

--- This GitHub Actions run's OIDC token for `audience`, masked in the job log before it is returned.
function M.github_actions(audience)
	local url, bearer = os.getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if not url or url == "" or not bearer or bearer == "" then
		fail("github_actions", "not in GitHub Actions with id-token: write (ACTIONS_ID_TOKEN_REQUEST_URL is unset)")
	end
	if type(audience) ~= "string" or audience == "" then fail("github_actions", "an audience is required") end
	local res = http.get(url .. (url:find("?", 1, true) and "&" or "?") .. "audience=" .. urlencode(audience),
		{ headers = { Authorization = "bearer " .. bearer }, timeout = M.timeouts.http })
	if res.status ~= 200 then fail("github_actions", "the token service answered " .. res.status) end
	local ok, body = pcall(json.decode, res.body)
	local value = ok and type(body) == "table" and body.value
	if type(value) ~= "string" or value == "" then fail("github_actions", "the token service answered no token") end
	io.stdout:write("::add-mask::" .. value .. "\n")
	io.stdout:flush()
	return value
end

return M
