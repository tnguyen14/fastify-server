const test = require("tap").test;
const crypto = require("crypto");
const { createServer: fastifyServer, routesWithAuth } = require("./");

test("create server", (t) => {
  fastifyServer();
  t.end();
});

test("create server pino-pretty", (t) => {
  fastifyServer({
    logger: {
      transport: {
        target: "pino-pretty",
      },
    },
  });
  t.end();
});

test("resource with shouldPerformJwtCheck false has no token check", async (t) => {
  const server = fastifyServer({ logger: false });
  server.register(
    routesWithAuth({ shouldPerformJwtCheck: false }, async (api, opts) => {
      api.get("/item", async () => ({ name: opts.name }));
    }),
    { prefix: "/v1", name: "item" }
  );
  const res = await server.inject({ url: "/v1/item" });
  t.equal(res.statusCode, 200, "register options reach routes, prefix once");
  t.same(res.json(), { name: "item" });
});

test("routesWithAuth validation", async (t) => {
  t.throws(() => routesWithAuth(), /options cannot be empty/);
  t.throws(
    () => routesWithAuth({ audience: "a" }),
    /routes must be a Fastify plugin/
  );
  t.throws(() => routesWithAuth({}, async () => {}), /audience is required/);
  const server = fastifyServer({ logger: false });
  server.register(routesWithAuth({ audience: "a" }, async () => {}));
  await t.rejects(server.ready(), /createServer needs auth0Domain/);
});

test("cors preflight allows PATCH and DELETE", async (t) => {
  const origin = "https://example.com";
  const server = fastifyServer({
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
  const server = fastifyServer({ logger: false, auth0Domain });
  server.get("/public", async () => ({ public: true }));
  server.register(
    routesWithAuth(
      {
        audience,
        shouldPerformJwtCheck: (request) => !request.url.startsWith("/open"),
      },
      async (api) => {
        api.get("/", async (request) => ({ sub: request.user.sub }));
        api.get("/open", async () => ({ open: true }));
        api.get("/healthcheck", async () => ({ ok: true }));
      }
    )
  );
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

  for (const url of ["/public", "/open", "/healthcheck"]) {
    t.equal(
      (await server.inject({ url })).statusCode,
      200,
      `${url} needs no token (outside resource, shouldPerformJwtCheck, nojwtCheckRoutes)`
    );
  }

  // Two resources side by side, each with its own audience
  const mcpAudience = "https://api.example.com/mcp";
  const multi = fastifyServer({ logger: false, auth0Domain });
  multi.register(
    routesWithAuth({ audience }, async (api) => {
      api.get("/", async (req) => ({ sub: req.user.sub }));
      api.get("/mcpx", async (req) => ({ sub: req.user.sub }));
    })
  );
  multi.register(
    routesWithAuth(
      { audience: mcpAudience, scopes: ["read:list"] },
      async (mcp) => {
        mcp.get("/mcp", async (req) => ({ sub: req.user.sub }));
        // routes in nested plugins inherit the resource's check
        mcp.register(async (nested) => {
          nested.get("/mcp/:id", async (req) => ({ sub: req.user.sub }));
        });
      }
    )
  );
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
    "other audience is rejected on the MCP resource"
  );
  t.ok(isInvalidToken(restOnMcp));

  const noScope = await call("/mcp", { aud: mcpAudience });
  t.equal(noScope.statusCode, 403, "missing required scope gets 403");
  t.match(noScope.headers["www-authenticate"], /error="insufficient_scope"/);

  t.equal(
    (await call("/", mcpClaims)).statusCode,
    401,
    "MCP audience is rejected on the REST resource"
  );
  t.equal(
    (await call("/", { aud: audience })).statusCode,
    200,
    "REST resource needs no scope"
  );
  t.equal(
    (await call("/mcpx", { aud: audience })).statusCode,
    200,
    "other resource keeps its own audience"
  );

  const mcpNoToken = await multi.inject({ url: "/mcp" });
  t.equal(mcpNoToken.statusCode, 401, "missing token on resource gets 401");
  t.equal(mcpNoToken.headers["www-authenticate"], "Bearer");
});
