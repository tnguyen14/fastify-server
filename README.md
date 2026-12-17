## Simple fastify server

Requires Node.js 20+ and Fastify 5. JWT verification uses [`@auth0/auth0-fastify-api`](https://github.com/auth0/auth0-fastify/tree/main/packages/auth0-fastify-api).

### Usage

```js
require("dotenv").config();

const server = require("@tridnguyen/fastify-server")({
  auth0Domain: "tridnguyen.auth0.com",
  audience: "https://example-api.tridnguyen.com",
  allowedOrigins: [
    "https://subdomain.tridnguyen.com",
    "https://tridnguyen.com",
  ],
  shouldPerformJwtCheck: false,
});

server.setErrorHandler((err, request, reply) => {
  console.error(err);
  reply.send(err);
});

async function start() {
  try {
    await server.listen(process.env.PORT || 3000, "0.0.0.0");
    console.log("Server started");
  } catch (err) {
    console.error(err);
    process.exit(1);
  }
}

start();
```

#### Options

- `options.logger`: boolean. Defaults to `false`.
- `options.ignoreTrailingSlash`: boolean. Defaults to `true`.
- `options.auth0Domain`: string. Required unless `shouldPerformJwtCheck` is `false`.
- `options.audience`: string. Required unless `shouldPerformJwtCheck` is `false`. Should be the Auth0 API identifier (e.g. `https://your-api.example.com`).
- `options.resources`: array. Optional. Extra protected resources, each verified against its own audience instead of `options.audience`: `[{ prefix: "/mcp", audience: "https://api.example.com/mcp", scopes: ["read:list"] }]`. A route matches when its path equals `prefix` or starts with `prefix/`. `scopes` (optional) must all be present in the token's `scope`, otherwise the response is `403` with `error="insufficient_scope"`. Routes outside every prefix keep using `options.audience` with no scope check.
- `options.allowedOrigins`: array. Defaults to `[]`.
- `options.shouldPerformJwtCheck`: boolean or a function. If a function, it should return `true` if jwt validation is needed, `false` otherwise. Default to validate JWT.

#### Token verification

Tokens must be RS256, signed by a key from the tenant JWKS, with an unexpired `exp`, an `iat`, `aud` containing `options.audience`, and `iss` matching the tenant's OIDC discovery document (`https://<auth0Domain>/`).

On failure the server responds per RFC 6750:

- No `Authorization` header: `401`, `WWW-Authenticate: Bearer`
- Malformed `Authorization` header: `400`, `error="invalid_request"`
- Token fails verification (bad signature, expired, wrong `aud` or `iss`): `401`, `error="invalid_token"`

Verification errors use the plugin's `{ error, error_description }` body.
