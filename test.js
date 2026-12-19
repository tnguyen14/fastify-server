const test = require("tap").test;
const crypto = require("crypto");
const fastifyServer = require("./");

test("create server", (t) => {
  fastifyServer({
    shouldPerformJwtCheck: false,
  });
  t.end();
});

test("create server pino-pretty", (t) => {
  fastifyServer({
    shouldPerformJwtCheck: false,
    logger: {
      transport: {
        target: "pino-pretty",
      },
    },
  });
  t.end();
});

test("protectedResource is a no-op without JWT checks", async (t) => {
  const server = fastifyServer({ shouldPerformJwtCheck: false, logger: false });
  server.register(async (mcp) => {
    await mcp.register(fastifyServer.protectedResource, { audience: "b" });
    mcp.get("/mcp", async () => ({ ok: true }));
  });
  const res = await server.inject({ url: "/mcp" });
  t.equal(res.statusCode, 200);
});

test("cors preflight allows PATCH and DELETE", async (t) => {
  const origin = "https://example.com";
  const server = fastifyServer({
    shouldPerformJwtCheck: false,
    logger: false,
    allowedOrigins: [origin],
  });
  server.patch("/item", async () => ({}));
  for (const method of ["PUT", "PATCH", "DELETE"]) {
    const res = await server.inject({
      method: "OPTIONS",
      url: "/item",
      headers: { origin, "access-control-request-method": method },
    });
    t.equal(res.statusCode, 204);
    t.match(res.headers["access-control-allow-methods"], method);
  }
  await server.close();
});

function base64url(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

test("jwt claim verification", async (t) => {
  const kid = "test-key";
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = {
    ...publicKey.export({ format: "jwk" }),
    kid,
    alg: "RS256",
    use: "sig",
  };
  const auth0Domain = "test.auth0.com";
  const validIss = `https://${auth0Domain}/`;

  // Serve OIDC discovery and JWKS for the fake tenant
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.host !== auth0Domain) {
      return realFetch(input, init);
    }
    const json = (body) =>
      new Response(JSON.stringify(body), {
        headers: { "content-type": "application/json" },
      });
    if (url.pathname === "/.well-known/openid-configuration") {
      return json({
        issuer: validIss,
        jwks_uri: `${validIss}.well-known/jwks.json`,
        authorization_endpoint: `${validIss}authorize`,
        token_endpoint: `${validIss}oauth/token`,
      });
    }
    if (url.pathname === "/.well-known/jwks.json") {
      return json({ keys: [jwk] });
    }
    return new Response("not found", { status: 404 });
  };
  t.teardown(() => {
    globalThis.fetch = realFetch;
  });

  const audience = "https://api.example.com";
  const server = fastifyServer({
    logger: false,
    auth0Domain,
    audience,
  });
  server.get("/", async (request) => ({ sub: request.user.sub }));
  t.teardown(() => server.close());

  const sign = (payload) => {
    const header = base64url({ alg: "RS256", typ: "JWT", kid });
    const input = `${header}.${base64url(payload)}`;
    const signature = crypto
      .sign("RSA-SHA256", Buffer.from(input), privateKey)
      .toString("base64url");
    return `${input}.${signature}`;
  };
  const nowSeconds = () => Math.floor(Date.now() / 1000);
  // iat is now and exp is 60s from now; pass a claim as undefined to omit it
  const request = (claims) => {
    const payload = {
      sub: "user",
      iat: nowSeconds(),
      exp: nowSeconds() + 60,
      ...claims,
    };
    for (const key of Object.keys(payload)) {
      if (payload[key] === undefined) delete payload[key];
    }
    return server.inject({
      url: "/",
      headers: { authorization: `Bearer ${sign(payload)}` },
    });
  };
  const isInvalidToken = (res) =>
    /^Bearer .*error="invalid_token"/.test(res.headers["www-authenticate"]);

  const ok = await request({ aud: audience, iss: validIss });
  t.equal(ok.statusCode, 200, "accepts matching aud and iss");
  t.same(ok.json(), { sub: "user" });

  const okArrayAud = await request({
    aud: [audience, `https://${auth0Domain}/userinfo`],
    iss: validIss,
  });
  t.equal(okArrayAud.statusCode, 200, "accepts aud array containing audience");

  const rejections = {
    "rejects wrong aud": {
      aud: "https://other-api.example.com",
      iss: validIss,
    },
    "rejects missing aud": { iss: validIss },
    "rejects wrong iss": { aud: audience, iss: "https://evil.example.com/" },
    "rejects iss without trailing slash": {
      aud: audience,
      iss: `https://${auth0Domain}`,
    },
    "rejects missing exp": { aud: audience, iss: validIss, exp: undefined },
    "rejects expired token": {
      aud: audience,
      iss: validIss,
      exp: nowSeconds() - 60,
    },
  };
  for (const [name, claims] of Object.entries(rejections)) {
    const res = await request(claims);
    t.equal(res.statusCode, 401, name);
    t.ok(isInvalidToken(res), `${name}: invalid_token challenge`);
  }

  const noToken = await server.inject({ url: "/" });
  t.equal(noToken.statusCode, 401, "rejects missing token with 401");
  t.equal(
    noToken.headers["www-authenticate"],
    "Bearer",
    "challenge for missing token has no error code"
  );

  const malformed = await server.inject({
    url: "/",
    headers: { authorization: "Basic abc" },
  });
  t.equal(malformed.statusCode, 400, "malformed header is a bad request");
  t.match(
    malformed.headers["www-authenticate"],
    /^Bearer .*error="invalid_request"/
  );

  const garbage = await server.inject({
    url: "/",
    headers: { authorization: "Bearer not-a-jwt" },
  });
  t.equal(garbage.statusCode, 401, "rejects unparseable token");
  t.ok(isInvalidToken(garbage));

  // Per-route resources: their own audience and required scopes
  const mcpAudience = "https://api.example.com/mcp";
  const multi = fastifyServer({
    logger: false,
    auth0Domain,
    audience,
  });
  multi.get("/", async (req) => ({ sub: req.user.sub }));
  multi.get("/mcpx", async (req) => ({ sub: req.user.sub }));
  multi.register(async (mcp) => {
    await mcp.register(fastifyServer.protectedResource, {
      audience: mcpAudience,
      scopes: ["read:list"],
    });
    mcp.get("/mcp", async (req) => ({ sub: req.user.sub }));
    // routes in nested plugins inherit the resource's verifier
    mcp.register(async (nested) => {
      nested.get("/mcp/:id", async (req) => ({ sub: req.user.sub }));
    });
  });
  t.teardown(() => multi.close());

  const call = (url, claims) => {
    const payload = {
      sub: "user",
      iss: validIss,
      iat: nowSeconds(),
      exp: nowSeconds() + 60,
      ...claims,
    };
    return multi.inject({
      url,
      headers: { authorization: `Bearer ${sign(payload)}` },
    });
  };
  const mcpClaims = { aud: mcpAudience, scope: "read:list" };

  t.equal(
    (await call("/mcp", mcpClaims)).statusCode,
    200,
    "resource accepts its audience with scope"
  );
  t.equal(
    (await call("/mcp/abc", mcpClaims)).statusCode,
    200,
    "nested plugin routes use the resource verifier"
  );

  const restOnMcp = await call("/mcp", { aud: audience, scope: "read:list" });
  t.equal(
    restOnMcp.statusCode,
    401,
    "default audience is rejected on the resource"
  );
  t.ok(isInvalidToken(restOnMcp));

  const noScope = await call("/mcp", { aud: mcpAudience });
  t.equal(noScope.statusCode, 403, "missing required scope gets 403");
  t.match(noScope.headers["www-authenticate"], /error="insufficient_scope"/);

  t.equal(
    (await call("/", mcpClaims)).statusCode,
    401,
    "resource audience is rejected elsewhere"
  );
  t.equal(
    (await call("/", { aud: audience })).statusCode,
    200,
    "default routes need no scope"
  );
  t.equal(
    (await call("/mcpx", { aud: audience })).statusCode,
    200,
    "routes outside the resource use the default audience"
  );

  const mcpNoToken = await multi.inject({ url: "/mcp" });
  t.equal(mcpNoToken.statusCode, 401, "missing token on resource gets 401");
  t.equal(mcpNoToken.headers["www-authenticate"], "Bearer");
});

test("protectedResource requires an audience", async (t) => {
  const server = fastifyServer({
    logger: false,
    auth0Domain: "x.auth0.com",
    audience: "a",
  });
  server.register(async (mcp) => {
    await mcp.register(fastifyServer.protectedResource, {});
  });
  await t.rejects(server.ready(), /audience is required/);
});
