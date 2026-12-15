-- Self-test for prova-jwt, scripted tier: throwaway keys, tokens this file signs, and issuers stood
-- up with http.mock. It needs openssl and nothing else. docs/design/contract.md, "What is proven where".

local jwt = require("jwt")
local C = "docs/design/contract.md#"
local NEEDS = { "openssl" }
local ALGS = { "RS256", "RS384", "RS512", "ES256", "ES384" }

local function b64url(s)
	return (base64.encode(s):gsub("%+", "-"):gsub("/", "_"):gsub("=+$", ""))
end

local function segments(tok)
	return tok:match("^([^.]*)%.([^.]*)%.([^.]*)$")
end

local keys = {}
local function key(alg)
	keys[alg] = keys[alg] or jwt.keypair(alg)
	return keys[alg]
end

local function now() return os.time() end

local function claims(extra)
	local c = { sub = "x", aud = "a", exp = now() + 300 }
	for k, v in pairs(extra or {}) do c[k] = v end
	return c
end

local function refused(t, check, f, ...)
	local ok, err = pcall(f, ...)
	t:expect(ok, check):is_false()
	t:expect(tostring(err), check):contains("jwt: " .. check)
	return tostring(err)
end

prova.test("the namespace exports decode, verify, keys, thumbprint, keypair, sign and github_actions", { covers = C .. "namespace" }, function(t)
	for _, name in ipairs({ "decode", "verify", "keys", "thumbprint", "keypair", "sign", "github_actions" }) do
		t:expect(type(jwt[name]), name):equals("function")
	end
end)

prova.test("decode reads the header and claims without verifying", { covers = C .. "decode" }, function(t)
	local tok = b64url('{"alg":"RS256","kid":"k1"}') .. "." .. b64url('{"sub":"a","n":1}') .. ".c2ln"
	local d = jwt.decode(tok)
	t:expect(d.header.kid):equals("k1")
	t:expect(d.claims.sub):equals("a")
	t:expect(d.claims.n):equals(1)
	t:expect(d.signature):equals("sig")
end)

prova.test("a malformed token raises, and the error does not carry it", { covers = C .. "decode" }, function(t)
	local body = b64url('{"sub":"a"}')
	local bad = {
		"a.b", "a.b.c.d", "",
		b64url('{"alg":"RS256"}') .. ".***." .. "c2ln",
		b64url("[1,2]") .. "." .. body .. ".c2ln",
		b64url("not json") .. "." .. body .. ".c2ln",
	}
	for _, tok in ipairs(bad) do
		local err = refused(t, "malformed", jwt.decode, tok)
		if #tok > 4 then t:expect(err:find(tok, 1, true), "the token is not in the error"):equals(nil) end
	end
	refused(t, "malformed", jwt.decode, 42)
end)

prova.test("the thumbprint is RFC 7638's", { covers = C .. "thumbprint" }, function(t)
	local rfc = {
		kty = "RSA", e = "AQAB",
		n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	}
	t:expect(jwt.thumbprint(rfc)):equals("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
end)

prova.test("every algorithm signs a token its own key verifies, and HS256 signs with a secret", { requires = NEEDS, covers = C .. "keypair-sign" }, function(t)
	for _, alg in ipairs(ALGS) do
		local kp = key(alg)
		t:expect(kp.jwk.kid, alg):equals(jwt.thumbprint(kp.jwk))
		t:expect(kp.private_pem, alg):contains("PRIVATE KEY")
		local tok = jwt.sign(claims(), { key = kp })
		t:expect(jwt.decode(tok).header.alg, alg):equals(alg)
		t:expect(jwt.verify(tok, { jwks = kp.jwks, audience = "a" }).sub, alg):equals("x")
	end
	local hs = jwt.sign(claims(), { secret = "s3cret-value" })
	t:expect(jwt.verify(hs, { secret = "s3cret-value", audience = "a" }).sub):equals("x")
end)

prova.test("integers with a high first bit and short EC coordinates still verify", { requires = NEEDS, covers = C .. "keypair-sign" }, function(t)
	local es = key("ES256")
	for i = 1, 40 do
		local tok = jwt.sign(claims({ i = i }), { key = es })
		t:expect(jwt.verify(tok, { jwks = es.jwks, audience = "a" }).i):equals(i)
	end
	for i = 1, 10 do
		local kp = jwt.keypair("RS256")
		t:expect(jwt.verify(jwt.sign(claims(), { key = kp }), { jwks = kp.jwks, audience = "a" }).sub, "rsa key " .. i):equals("x")
	end
end)

prova.test("verify's options are checked before anything else", { requires = NEEDS, covers = C .. "options" }, function(t)
	local kp = key("RS256")
	local tok = jwt.sign(claims(), { key = kp })
	refused(t, "options", jwt.verify, tok, { jwks = kp.jwks })
	refused(t, "options", jwt.verify, tok, { audience = "a" })
	refused(t, "options", jwt.verify, tok, { jwks = kp.jwks, secret = "s", audience = "a" })
	refused(t, "options", jwt.verify, tok, { jwks = kp.jwks, audience = "a", aud = "a" })
	t:expect(jwt.verify(tok, { jwks = kp.jwks, audience = false }).sub, "audience = false skips"):equals("x")
end)

prova.test("a tampered payload or header, or another key's signature, fails the signature", { requires = NEEDS, covers = C .. "signature" }, function(t)
	for _, alg in ipairs({ "RS256", "ES256" }) do
		local kp = key(alg)
		local h, _, s = segments(jwt.sign(claims({ role = "user" }), { key = kp }))
		refused(t, "signature", jwt.verify, h .. "." .. b64url(json.encode(claims({ role = "admin" }))) .. "." .. s, { jwks = kp.jwks, audience = "a" })
		local _, p = segments(jwt.sign(claims(), { key = kp }))
		local h2 = b64url(json.encode({ alg = alg, kid = kp.jwk.kid, typ = "JWT", extra = 1 }))
		refused(t, "signature", jwt.verify, h2 .. "." .. p .. "." .. s, { jwks = kp.jwks, audience = "a" })
		local other = jwt.keypair(alg)
		local forged = jwt.sign(claims(), { key = other, header = { kid = kp.jwk.kid } })
		refused(t, "signature", jwt.verify, forged, { jwks = kp.jwks, audience = "a" })
	end
end)

prova.test("alg none is refused in any case, with or without a signature", { requires = NEEDS, covers = C .. "alg-none" }, function(t)
	local kp = key("RS256")
	local body = b64url(json.encode(claims()))
	for _, alg in ipairs({ "none", "None", "NONE" }) do
		local head = b64url(json.encode({ alg = alg, kid = kp.jwk.kid }))
		refused(t, "algorithm", jwt.verify, head .. "." .. body .. ".", { jwks = kp.jwks, audience = "a" })
		refused(t, "algorithm", jwt.verify, head .. "." .. body .. ".c2ln", { jwks = kp.jwks, audience = "a" })
		refused(t, "algorithm", jwt.verify, head .. "." .. body .. ".", { secret = "s", audience = "a" })
	end
end)

prova.test("a header alg its key does not fit, or one not allowed, is refused", { requires = NEEDS, covers = C .. "alg-agrees-with-key" }, function(t)
	local rs, es = key("RS256"), key("ES256")
	local function reheaded(kp, alg)
		local _, p, s = segments(jwt.sign(claims(), { key = kp }))
		return b64url(json.encode({ alg = alg, kid = kp.jwk.kid })) .. "." .. p .. "." .. s
	end
	refused(t, "algorithm", jwt.verify, reheaded(rs, "ES256"), { jwks = rs.jwks, audience = "a" })
	refused(t, "algorithm", jwt.verify, reheaded(es, "ES384"), { jwks = es.jwks, audience = "a" })
	refused(t, "algorithm", jwt.verify, reheaded(rs, "RS384"), { jwks = rs.jwks, audience = "a" })
	-- Many issuers publish keys without `alg`; then the key's type alone must refuse the swap.
	local function bare(kp)
		local k = {}
		for name, v in pairs(kp.jwk) do k[name] = v end
		k.alg = nil
		return { keys = { k } }
	end
	refused(t, "algorithm", jwt.verify, reheaded(rs, "ES256"), { jwks = bare(rs), audience = "a" })
	refused(t, "algorithm", jwt.verify, reheaded(es, "ES384"), { jwks = bare(es), audience = "a" })
	refused(t, "algorithm", jwt.verify, reheaded(es, "RS256"), { jwks = bare(es), audience = "a" })
	t:expect(jwt.verify(jwt.sign(claims(), { key = rs }), { jwks = bare(rs), audience = "a" }).sub, "a bare key still verifies its own alg"):equals("x")
	refused(t, "algorithm", jwt.verify, jwt.sign(claims(), { key = rs }), { jwks = rs.jwks, audience = "a", algorithms = { "ES256" } })
	refused(t, "algorithm", jwt.verify, reheaded(rs, "PS256"), { jwks = rs.jwks, audience = "a", algorithms = { "PS256" } })
end)

prova.test("HS256 verifies only with an explicit secret, never against a key set", { requires = NEEDS, covers = C .. "hs-secret-only" }, function(t)
	local kp = key("RS256")
	local pub = shell.run({ "openssl", "pkey", "-pubout" }, { stdin = kp.private_pem, timeout = "30s", check = true }).stdout
	local confused = jwt.sign(claims(), { secret = pub, header = { kid = kp.jwk.kid } })
	refused(t, "algorithm", jwt.verify, confused, { jwks = kp.jwks, audience = "a" })
	refused(t, "algorithm", jwt.verify, confused, { jwks = kp.jwks, audience = "a", algorithms = { "HS256" } })
	t:expect(jwt.verify(confused, { secret = pub, audience = "a" }).sub, "with the secret itself"):equals("x")
	refused(t, "signature", jwt.verify, jwt.sign(claims(), { secret = "one" }), { secret = "two", audience = "a" })
	refused(t, "algorithm", jwt.verify, jwt.sign(claims(), { key = kp }), { secret = "s", audience = "a" })
end)

prova.test("kid picks the key in a mixed set; without kid the fitting key is found; none fitting is no key", { requires = NEEDS, covers = C .. "key-selection" }, function(t)
	local rs, es, rs2 = key("RS256"), key("ES256"), key("RS384")
	local set = { keys = { es.jwk, rs2.jwk, rs.jwk } }
	t:expect(jwt.verify(jwt.sign(claims(), { key = rs }), { jwks = set, audience = "a" }).sub):equals("x")
	local unnamed = jwt.sign(claims(), { key = es, header = { kid = false } })
	t:expect(jwt.decode(unnamed).header.kid, "no kid in the header"):equals(nil)
	t:expect(jwt.verify(unnamed, { jwks = set, audience = "a" }).sub):equals("x")
	refused(t, "no key", jwt.verify, jwt.sign(claims(), { key = rs, header = { kid = "elsewhere" } }), { jwks = set, audience = "a" })
	refused(t, "no key", jwt.verify, jwt.sign(claims(), { key = key("ES384"), header = { kid = false } }), { jwks = set, audience = "a" })
end)

prova.test("exp, nbf and iat hold outside leeway and pass inside it; no exp is expired", { requires = NEEDS, covers = C .. "time-claims" }, function(t)
	local kp = key("ES256")
	local function check(c, opts)
		local o = { jwks = kp.jwks, audience = "a" }
		for k, v in pairs(opts or {}) do o[k] = v end
		return jwt.verify(jwt.sign(c, { key = kp }), o)
	end
	local n = now()
	refused(t, "expired", check, claims({ exp = n - 90 }))
	t:expect(check(claims({ exp = n - 30 })).sub):equals("x")
	refused(t, "not yet valid", check, claims({ nbf = n + 90 }))
	t:expect(check(claims({ nbf = n + 30 })).sub):equals("x")
	refused(t, "issued in the future", check, claims({ iat = n + 90 }))
	t:expect(check(claims({ iat = n + 30 })).sub):equals("x")
	refused(t, "expired", check, { sub = "x", aud = "a" })
	refused(t, "expired", check, claims({ exp = n - 20 }), { leeway = 10 })
	t:expect(check(claims({ exp = n - 100 }), { leeway = 120 }).sub):equals("x")
end)

prova.test("the audience may be a string or list on either side; any match passes", { requires = NEEDS, covers = C .. "audience" }, function(t)
	local kp = key("RS256")
	local function aud(token_aud, expected)
		return jwt.verify(jwt.sign(claims({ aud = token_aud }), { key = kp }), { jwks = kp.jwks, audience = expected })
	end
	t:expect(aud("a", "a").sub):equals("x")
	t:expect(aud({ "b", "a" }, "a").sub):equals("x")
	t:expect(aud("a", { "z", "a" }).sub):equals("x")
	t:expect(aud({ "b", "c" }, { "z", "c" }).sub):equals("x")
	local err = refused(t, "audience", aud, "a", "b")
	t:expect(err):contains("expected b, got a")
	refused(t, "audience", aud, { "b", "c" }, { "a" })
end)

prova.test("a wrong issuer is refused", { requires = NEEDS, covers = C .. "issuer" }, function(t)
	local kp = key("RS256")
	local tok = jwt.sign(claims({ iss = "https://issuer.example" }), { key = kp })
	t:expect(jwt.verify(tok, { jwks = kp.jwks, issuer = "https://issuer.example", audience = "a" }).sub):equals("x")
	refused(t, "issuer", jwt.verify, tok, { jwks = kp.jwks, issuer = "https://other.example", audience = "a" })
end)

prova.test("claims match as a shape: named keys equal, nested tables recursive, others ignored", { requires = NEEDS, covers = C .. "claims-shape" }, function(t)
	local kp = key("ES256")
	local tok = jwt.sign(claims({ repository = "acme/app", ref = "refs/heads/dev", ctx = { env = "prod", n = 2 } }), { key = kp })
	local function want(shape) return jwt.verify(tok, { jwks = kp.jwks, audience = "a", claims = shape }) end
	t:expect(want({ repository = "acme/app", ctx = { env = "prod" } }).sub):equals("x")
	t:expect(refused(t, "claim ref", want, { ref = "refs/heads/main" })):contains("claim ref: expected refs/heads/main, got refs/heads/dev")
	t:expect(refused(t, "claim workflow", want, { workflow = "ci" })):contains("claim workflow: missing")
	t:expect(refused(t, "claim ctx.env", want, { ctx = { env = "dev" } })):contains("claim ctx.env: expected dev, got prod")
	refused(t, "claim sub", want, { sub = { nested = true } })
end)

-- An OIDC issuer: discovery at /.well-known/openid-configuration, the key set at /jwks.
local function issuer(t, jwks)
	local m = http.mock(t)
	local hits = { discovery = 0, jwks = 0 }
	m:on{ path_matches = "^/" }:reply(function(req)
		if req.path == "/.well-known/openid-configuration" then
			hits.discovery = hits.discovery + 1
			return { status = 200, json = { issuer = m.url, jwks_uri = m.url .. "/jwks" } }
		elseif req.path == "/jwks" then
			hits.jwks = hits.jwks + 1
			return { status = 200, json = jwks }
		elseif req.path == "/broken/.well-known/openid-configuration" then
			return { status = 500, body = "down" }
		elseif req.path == "/nokeys/.well-known/openid-configuration" then
			return { status = 200, json = { issuer = m.url .. "/nokeys" } }
		end
		return { status = 404 }
	end)
	return m, hits
end

prova.test("an issuer's keys are found by discovery and verify its token", { requires = NEEDS, covers = C .. "discovery" }, function(t)
	local kp = key("RS256")
	local m = issuer(t, kp.jwks)
	t:expect(jwt.keys(m.url).keys[1].kid):equals(kp.jwk.kid)
	local tok = jwt.sign(claims({ iss = m.url }), { key = kp })
	t:expect(jwt.verify(tok, { issuer = m.url, audience = "a" }).sub):equals("x")
	refused(t, "issuer", jwt.verify, jwt.sign(claims({ iss = "https://elsewhere.example" }), { key = kp }), { issuer = m.url, audience = "a" })
end)

prova.test("discovery that fails or names no jwks_uri raises naming the URL", { covers = C .. "discovery" }, function(t)
	local m = issuer(t, { keys = {} })
	t:expect(refused(t, "discovery", jwt.keys, m.url .. "/broken")):contains(m.url .. "/broken/.well-known/openid-configuration answered 500")
	t:expect(refused(t, "discovery", jwt.keys, m.url .. "/nokeys")):contains("names no jwks_uri")
	refused(t, "discovery", jwt.keys, "not a url")
end)

prova.test("a jwks_url is fetched once per run; a JWKS given as JSON text works like a table", { requires = NEEDS, covers = C .. "jwks-sources" }, function(t)
	local kp = key("ES384")
	local m, hits = issuer(t, kp.jwks)
	local tok = jwt.sign(claims(), { key = kp })
	t:expect(jwt.verify(tok, { jwks_url = m.url .. "/jwks", audience = "a" }).sub):equals("x")
	t:expect(jwt.verify(tok, { jwks_url = m.url .. "/jwks", audience = "a" }).sub):equals("x")
	t:expect(hits.jwks, "fetched once"):equals(1)
	t:expect(jwt.verify(tok, { jwks = json.encode(kp.jwks), audience = "a" }).sub):equals("x")
	refused(t, "keys", jwt.verify, tok, { jwks = "{not json", audience = "a" })
	refused(t, "keys", jwt.verify, tok, { jwks = { nope = true }, audience = "a" })
end)

prova.test("no refusal carries the token or its signature", { requires = NEEDS, covers = C .. "no-token-in-errors" }, function(t)
	local kp = key("RS256")
	local tok = jwt.sign(claims({ repository = "acme/app", iss = "https://i.example" }), { key = kp })
	local _, _, sig = segments(tok)
	local h, _, s = segments(tok)
	local cases = {
		{ tok, { jwks = kp.jwks } },
		{ tok, { jwks = kp.jwks, audience = "b" } },
		{ tok, { jwks = kp.jwks, audience = "a", issuer = "https://j.example" } },
		{ tok, { jwks = kp.jwks, audience = "a", claims = { repository = "other/app" } } },
		{ tok, { jwks = jwt.keypair("RS256").jwks, audience = "a" } },
		{ h .. "." .. b64url('{"exp":1}') .. "." .. s, { jwks = kp.jwks, audience = "a" } },
		{ tok .. "x", { jwks = kp.jwks, audience = "a" } },
		{ tok, { secret = "s", audience = "a" } },
	}
	for i, case in ipairs(cases) do
		local ok, err = pcall(jwt.verify, case[1], case[2])
		t:expect(ok, "case " .. i):is_false()
		t:expect(tostring(err):find(tok, 1, true), "case " .. i .. " carries the token"):equals(nil)
		t:expect(tostring(err):find(sig, 1, true), "case " .. i .. " carries the signature"):equals(nil)
	end
end)

prova.test("tokens, private keys and secrets never reach openssl's argv", { requires = NEEDS, covers = C .. "no-secret-in-argv" }, function(t)
	local kp = jwt.keypair("ES256")
	local real, argvs = shell.run, {}
	shell.run = function(argv, opts)
		argvs[#argvs + 1] = type(argv) == "table" and table.concat(argv, " ") or argv
		return real(argv, opts)
	end
	t:defer(function() shell.run = real end)
	local tok = jwt.sign(claims(), { key = kp })
	jwt.verify(tok, { jwks = kp.jwks, audience = "a" })
	pcall(jwt.verify, tok, { jwks = jwt.keypair("ES256").jwks, audience = "a" })
	shell.run = real
	local pem_body = kp.private_pem:match("%-%-%-%-%-\n(.-)\n")
	local _, _, sig = segments(tok)
	t:expect(#argvs > 0, "openssl ran"):is_true()
	for _, a in ipairs(argvs) do
		t:expect(a:find(tok, 1, true), "token in argv"):equals(nil)
		t:expect(a:find(sig, 1, true), "signature in argv"):equals(nil)
		t:expect(a:find(pem_body, 1, true), "private key in argv"):equals(nil)
		t:expect(a:find("PRIVATE KEY", 1, true), "a PEM in argv"):equals(nil)
	end
end)

-- Run `f` with ACTIONS_ID_TOKEN_REQUEST_* set to `env` and stdout captured.
local function in_actions(t, env, f)
	local getenv, stdout, out = os.getenv, io.stdout, {}
	os.getenv = function(name)
		if env[name] ~= nil then return env[name] or nil end
		if name:match("^ACTIONS_ID_TOKEN_REQUEST_") then return nil end
		return getenv(name)
	end
	io.stdout = { write = function(_, s) out[#out + 1] = s end, flush = function() end }
	local ok, res = pcall(f)
	os.getenv, io.stdout = getenv, stdout
	return ok, res, table.concat(out)
end

prova.test("github_actions fetches the run's token for the audience and masks it first", { covers = C .. "github-actions" }, function(t)
	local m = http.mock(t)
	local seen = {}
	m:on{ path = "/idtoken" }:reply(function(req)
		seen.auth, seen.audience, seen.version = req.headers["authorization"], req.query.audience, req.query["api-version"]
		return { status = 200, json = { value = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl", count = 1 } }
	end)
	local env = { ACTIONS_ID_TOKEN_REQUEST_URL = m.url .. "/idtoken?api-version=2.0", ACTIONS_ID_TOKEN_REQUEST_TOKEN = "request-bearer" }
	local ok, tok, out = in_actions(t, env, function() return jwt.github_actions("prova-jwt") end)
	t:expect(ok, tostring(tok)):is_true()
	t:expect(tok):equals("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl")
	t:expect(seen.auth):equals("bearer request-bearer")
	t:expect(seen.audience):equals("prova-jwt")
	t:expect(seen.version):equals("2.0")
	t:expect(out):equals("::add-mask::" .. tok .. "\n")
end)

prova.test("outside Actions github_actions says so", { covers = C .. "github-actions" }, function(t)
	local ok, err, out = in_actions(t, { ACTIONS_ID_TOKEN_REQUEST_URL = false, ACTIONS_ID_TOKEN_REQUEST_TOKEN = false },
		function() return jwt.github_actions("prova-jwt") end)
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("jwt: github_actions: not in GitHub Actions with id-token: write")
	t:expect(out):equals("")
end)

prova.test("discovery whose issuer is not the one asked is refused", { covers = C .. "discovery" }, function(t)
	local m = issuer(t, { keys = {} })
	t:expect(refused(t, "discovery", jwt.keys, m.url .. "/")):contains("names issuer " .. m.url .. ", not " .. m.url .. "/")
end)

prova.test("a kid the fetched set lacks fetches the set once more, so a rotated key verifies", { requires = NEEDS, covers = C .. "key-selection" }, function(t)
	local old, new = jwt.keypair("ES256"), jwt.keypair("ES256")
	local served = old.jwks
	local m = http.mock(t)
	local fetches = 0
	m:on{ path_matches = "^/" }:reply(function(req)
		if req.path == "/.well-known/openid-configuration" then
			return { status = 200, json = { issuer = m.url, jwks_uri = m.url .. "/jwks" } }
		end
		fetches = fetches + 1
		return { status = 200, json = served }
	end)
	local function check(kp) return jwt.verify(jwt.sign(claims({ iss = m.url }), { key = kp }), { issuer = m.url, audience = "a" }) end
	t:expect(check(old).sub):equals("x")
	t:expect(fetches, "first fetch"):equals(1)
	served = new.jwks
	t:expect(check(new).sub, "the rotated key verifies"):equals("x")
	t:expect(fetches, "one refetch"):equals(2)
	refused(t, "no key", check, jwt.keypair("ES256"))
	t:expect(fetches, "one refetch per unknown kid, never a loop"):equals(3)
end)

prova.test("a key marked for encryption is never used to verify", { requires = NEEDS, covers = C .. "key-selection" }, function(t)
	local kp = key("RS256")
	local enc = {}
	for k, v in pairs(kp.jwk) do enc[k] = v end
	enc.use = "enc"
	local tok = jwt.sign(claims(), { key = kp })
	t:expect(refused(t, "no key", jwt.verify, tok, { jwks = { keys = { enc } }, audience = "a" })):contains("is for enc, not signatures")
	refused(t, "no key", jwt.verify, jwt.sign(claims(), { key = kp, header = { kid = false } }), { jwks = { keys = { enc } }, audience = "a" })
end)

prova.test("an oct key in the set never verifies HS256, even when HS256 is allowed", { covers = C .. "hs-secret-only" }, function(t)
	local set = { keys = { { kty = "oct", kid = "h1", k = b64url("shared-secret"), alg = "HS256" } } }
	local tok = jwt.sign(claims(), { secret = "shared-secret", header = { kid = "h1" } })
	refused(t, "algorithm", jwt.verify, tok, { jwks = set, audience = "a", algorithms = { "HS256" } })
end)

prova.test("lists in claims mean contains each, in any order", { requires = NEEDS, covers = C .. "claims-shape" }, function(t)
	local kp = key("ES256")
	local tok = jwt.sign(claims({ groups = { "dev", "admin" }, items = { { name = "a", n = 1 }, { name = "b" } }, role = "ops" }), { key = kp })
	local function want(shape) return jwt.verify(tok, { jwks = kp.jwks, audience = "a", claims = shape }) end
	t:expect(want({ groups = { "admin" } }).sub):equals("x")
	t:expect(want({ groups = { "admin", "dev" } }).sub):equals("x")
	t:expect(want({ items = { { name = "b" } } }).sub):equals("x")
	t:expect(want({ role = { "ops" } }).sub, "a single value counts as a one-item list"):equals("x")
	t:expect(refused(t, "claim groups", want, { groups = { "admin", "ops" } })):contains('claim groups: missing ops in ["dev","admin"]')
	refused(t, "claim items", want, { items = { { name = "c" } } })
end)

prova.test("an RSA key under 2048 bits is refused", { requires = NEEDS, covers = C .. "rsa-key-size" }, function(t)
	local small = jwt.keypair("RS256", { bits = 1024 })
	local err = refused(t, "key", jwt.verify, jwt.sign(claims(), { key = small }), { jwks = small.jwks, audience = "a" })
	t:expect(err):contains("is 1024 bits; at least 2048 are required")
	t:expect(jwt.verify(jwt.sign(claims(), { key = key("RS256") }), { jwks = key("RS256").jwks, audience = "a" }).sub):equals("x")
	local strong = key("RS256")
	local unnamed = jwt.sign(claims(), { key = strong, header = { kid = false } })
	t:expect(jwt.verify(unnamed, { jwks = { keys = { small.jwk, strong.jwk } }, audience = "a" }).sub,
		"a weak key ahead of a strong one is skipped"):equals("x")
	refused(t, "key", jwt.verify, jwt.sign(claims(), { key = small, header = { kid = false } }), { jwks = { keys = { small.jwk } }, audience = "a" })
	refused(t, "keypair", jwt.keypair, "ES256", { bits = 2048 })
	refused(t, "keypair", jwt.keypair, "RS256", { bits = 512 })
end)
