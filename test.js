const test = require("tap").test;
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

const crypto = require("crypto");
const nock = require("nock");
const { createSigner } = require("fast-jwt");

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
  nock(`https://${auth0Domain}`)
    .persist()
    .get("/.well-known/jwks.json")
    .reply(200, { keys: [jwk] });
  t.teardown(() => nock.cleanAll());
  const audience = "https://api.example.com";
  const invalidTokenChallenge = 'Bearer error="invalid_token"';
  const server = fastifyServer({
    logger: false,
    auth0Domain,
    audience,
  });
  server.get("/", async (request) => ({ sub: request.user.sub }));
  t.teardown(() => server.close());

  const sign = createSigner({
    key: privateKey.export({ format: "pem", type: "pkcs8" }),
    algorithm: "RS256",
    kid,
  });
  const nowSeconds = () => Math.floor(Date.now() / 1000);
  // exp defaults to 60s from now; pass exp: undefined to omit it
  const request = (claims) => {
    const payload = { sub: "user", exp: nowSeconds() + 60, ...claims };
    for (const key of Object.keys(payload)) {
      if (payload[key] === undefined) delete payload[key];
    }
    return server.inject({
      url: "/",
      headers: { authorization: `Bearer ${sign(payload)}` },
    });
  };
  const validIss = `https://${auth0Domain}/`;

  const ok = await request({ aud: audience, iss: validIss });
  t.equal(ok.statusCode, 200, "accepts matching aud and iss");
  t.same(ok.json(), { sub: "user" });

  const okArrayAud = await request({
    aud: [audience, `https://${auth0Domain}/userinfo`],
    iss: validIss,
  });
  t.equal(okArrayAud.statusCode, 200, "accepts aud array containing audience");

  const wrongAud = await request({
    aud: "https://other-api.example.com",
    iss: validIss,
  });
  t.equal(wrongAud.statusCode, 401, "rejects wrong aud");
  t.equal(wrongAud.headers["www-authenticate"], invalidTokenChallenge);

  const noAud = await request({ iss: validIss });
  t.equal(noAud.statusCode, 401, "rejects missing aud");
  t.equal(noAud.headers["www-authenticate"], invalidTokenChallenge);

  const wrongIss = await request({
    aud: audience,
    iss: "https://evil.example.com/",
  });
  t.equal(wrongIss.statusCode, 401, "rejects wrong iss");
  t.equal(wrongIss.headers["www-authenticate"], invalidTokenChallenge);

  const missingSlashIss = await request({
    aud: audience,
    iss: `https://${auth0Domain}`,
  });
  t.equal(
    missingSlashIss.statusCode,
    401,
    "rejects iss without trailing slash"
  );
  t.equal(missingSlashIss.headers["www-authenticate"], invalidTokenChallenge);

  const noExp = await request({ aud: audience, iss: validIss, exp: undefined });
  t.equal(noExp.statusCode, 401, "rejects missing exp");
  t.equal(noExp.headers["www-authenticate"], invalidTokenChallenge);

  const expired = await request({
    aud: audience,
    iss: validIss,
    exp: nowSeconds() - 60,
  });
  t.equal(expired.statusCode, 401, "rejects expired token");
  t.equal(expired.headers["www-authenticate"], invalidTokenChallenge);

  const noToken = await server.inject({ url: "/" });
  t.equal(noToken.statusCode, 401, "rejects missing token with 401");
  t.equal(
    noToken.headers["www-authenticate"],
    "Bearer",
    "challenge for missing token has no error code"
  );

  const otherScheme = await server.inject({
    url: "/",
    headers: { authorization: "Basic abc" },
  });
  t.equal(otherScheme.statusCode, 401, "non-Bearer scheme counts as no token");
  t.equal(otherScheme.headers["www-authenticate"], "Bearer");

  const malformed = await server.inject({
    url: "/",
    headers: { authorization: "Bearer a b" },
  });
  t.equal(malformed.statusCode, 400, "malformed header is a bad request");
  t.equal(
    malformed.headers["www-authenticate"],
    'Bearer error="invalid_request"'
  );

  const garbage = await server.inject({
    url: "/",
    headers: { authorization: "Bearer not-a-jwt" },
  });
  t.equal(garbage.statusCode, 401, "rejects unparseable token");
  t.equal(garbage.headers["www-authenticate"], invalidTokenChallenge);
});
