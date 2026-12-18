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
});
