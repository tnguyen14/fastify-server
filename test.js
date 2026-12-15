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
const http = require("http");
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
  const jwksServer = http.createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  await new Promise((resolve) => jwksServer.listen(0, "127.0.0.1", resolve));
  t.teardown(() => jwksServer.close());

  const auth0Domain = "test.auth0.com";
  const audience = "https://api.example.com";
  const resourceMetadataUrl =
    "https://api.example.com/.well-known/oauth-protected-resource";
  const invalidTokenChallenge = `Bearer resource_metadata="${resourceMetadataUrl}", error="invalid_token"`;
  const server = fastifyServer({
    logger: false,
    auth0Domain,
    audience,
    jwksUri: `http://127.0.0.1:${jwksServer.address().port}/jwks.json`,
    resourceMetadataUrl,
  });
  server.get("/", async (request) => ({ sub: request.user.sub }));
  t.teardown(() => server.close());

  const sign = createSigner({
    key: privateKey.export({ format: "pem", type: "pkcs8" }),
    algorithm: "RS256",
    kid,
    expiresIn: 60000,
  });
  const request = (claims) =>
    server.inject({
      url: "/",
      headers: { authorization: `Bearer ${sign({ sub: "user", ...claims })}` },
    });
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

  const noToken = await server.inject({ url: "/" });
  t.equal(noToken.statusCode, 401, "rejects missing token with 401");
  t.equal(
    noToken.headers["www-authenticate"],
    `Bearer resource_metadata="${resourceMetadataUrl}"`,
    "challenge for missing token has no error code"
  );

  const malformed = await server.inject({
    url: "/",
    headers: { authorization: "Basic abc" },
  });
  t.equal(malformed.statusCode, 400, "malformed header is a bad request");
  t.equal(
    malformed.headers["www-authenticate"],
    `Bearer resource_metadata="${resourceMetadataUrl}", error="invalid_request"`
  );

  const garbage = await server.inject({
    url: "/",
    headers: { authorization: "Bearer not-a-jwt" },
  });
  t.equal(garbage.statusCode, 401, "rejects unparseable token");
  t.equal(garbage.headers["www-authenticate"], invalidTokenChallenge);
});

test("challenge without resourceMetadataUrl", async (t) => {
  const server = fastifyServer({
    logger: false,
    auth0Domain: "test.auth0.com",
    audience: "https://api.example.com",
  });
  server.get("/", async () => ({}));
  t.teardown(() => server.close());
  const res = await server.inject({ url: "/" });
  t.equal(res.statusCode, 401);
  t.equal(res.headers["www-authenticate"], "Bearer");
});
