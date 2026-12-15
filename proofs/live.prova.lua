-- Self-test for prova-jwt, live tier: GitHub's real OIDC issuer. The discovery proof needs the
-- network; the token proof runs only inside GitHub Actions with id-token: write and skips elsewhere.
-- docs/design/contract.md, "What is proven where".

local jwt = require("jwt")
local C = "docs/design/contract.md#"
local GITHUB = "https://token.actions.githubusercontent.com"

prova.test("GitHub's issuer is discoverable and every key it publishes converts", { requires = { "openssl", "internet" }, covers = C .. "live-github-issuer" }, function(t)
	local set = jwt.keys(GITHUB)
	t:expect(#set.keys > 0, "GitHub publishes keys"):is_true()
	for _, k in ipairs(set.keys) do
		t:expect(k.kty, tostring(k.kid)):equals("RSA")
		t:expect(#jwt.thumbprint(k), tostring(k.kid)):equals(43)
	end
	-- Each key must also be one openssl reads: a token signed by none of them fails on the
	-- signature, which is only reached after every key converted.
	local forged = jwt.sign({ aud = "x", exp = os.time() + 60 }, { key = jwt.keypair("RS256"), header = { kid = false } })
	local ok, err = pcall(jwt.verify, forged, { issuer = GITHUB, audience = "x" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("jwt: signature")
end)

prova.test("this CI run's own token verifies against GitHub and names this repository and commit", { covers = C .. "live-actions-token" }, function(t)
	if os.getenv("GITHUB_ACTIONS") ~= "true" then
		t:skip("not in GitHub Actions")
	end
	local tok = jwt.github_actions("prova-jwt")
	local claims = jwt.verify(tok, {
		issuer = GITHUB,
		audience = "prova-jwt",
		claims = { repository = os.getenv("GITHUB_REPOSITORY"), sha = os.getenv("GITHUB_SHA") },
	})
	t:expect(claims.repository):equals(os.getenv("GITHUB_REPOSITORY"))
end)
