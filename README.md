## Simple fastify server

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
- `options.resourceMetadataUrl`: string. Optional. URL of the OAuth 2.0 Protected Resource Metadata document (RFC 9728). When set, it is included as `resource_metadata` in the `WWW-Authenticate` challenge, which MCP clients use to discover the authorization server.
- `options.jwksUri`: string. Optional. Defaults to `https://<auth0Domain>/.well-known/jwks.json`. Mainly useful for tests.
- `options.allowedOrigins`: array. Defaults to `[]`.
- `options.shouldPerformJwtCheck`: boolean or a function. If a function, it should return `true` if jwt validation is needed, `false` otherwise. Default to validate JWT.

#### Token verification

Tokens must be RS256, signed by a key from the JWKS, unexpired, with `aud` containing `options.audience` and `iss` equal to `https://<auth0Domain>/`.

On failure the server responds per RFC 6750:

- No `Authorization` header: `401`, `WWW-Authenticate: Bearer resource_metadata="..."`
- Malformed `Authorization` header: `400`, `error="invalid_request"`
- Token fails verification (bad signature, expired, wrong `aud` or `iss`): `401`, `error="invalid_token"`
