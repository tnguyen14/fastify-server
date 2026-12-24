## Simple fastify server

Requires Node.js 20+ and Fastify 5. JWT verification uses [`@auth0/auth0-fastify-api`](https://github.com/auth0/auth0-fastify/tree/main/packages/auth0-fastify-api).

### Usage

```js
require("dotenv").config();

const { createServer, routesWithAuth } = require("@tridnguyen/fastify-server");

const auth0Domain = "tridnguyen.auth0.com";

const server = createServer({
  allowedOrigins: [
    "https://subdomain.tridnguyen.com",
    "https://tridnguyen.com",
  ],
});

// Routes registered directly on the server need no token
server.get("/healthcheck", async () => ({ ok: true }));

// Routes inside a resource need a token for its audience
server.register(
  routesWithAuth(
    { auth0Domain, audience: "https://example-api.tridnguyen.com" },
    require("./routes")
  )
);

server.setErrorHandler((err, request, reply) => {
  console.error(err);
  reply.send(err);
});

async function start() {
  try {
    await server.listen({ port: process.env.PORT || 3000, host: "0.0.0.0" });
    console.log("Server started");
  } catch (err) {
    console.error(err);
    process.exit(1);
  }
}

start();
```

#### `createServer(options)`

Sets up logging, CORS and `@fastify/sensible`. It does no token checks on its own.

- `options.logger`: boolean or pino options. Defaults to `{}`.
- `options.ignoreTrailingSlash`: boolean. Defaults to `true`.
- `options.allowedOrigins`: array. Defaults to `[]`.

#### `routesWithAuth(authOptions, routes)`

Returns a Fastify plugin to pass to `server.register()`. `routes` is a Fastify plugin. Options given to `server.register()` are passed on to it: `server.register(routesWithAuth({ audience }, routes), routesOptions)`. Its routes, including routes in plugins nested inside it, require a token for `authOptions.audience`. Each resource has its own encapsulated context, so several resources with different audiences can sit side by side:

```js
server.register(
  routesWithAuth({ auth0Domain, audience: API_AUDIENCE }, require("./routes"))
);
server.register(
  routesWithAuth(
    { auth0Domain, audience: MCP_AUDIENCE, scopes: ["read:list"] },
    async (mcp) => {
      mcp.post("/mcp", handler);
    }
  )
);
```

- `authOptions.auth0Domain`: string. Required unless `shouldPerformJwtCheck` is `false`. The Auth0 tenant that issues the tokens (e.g. `tridnguyen.auth0.com`).
- `authOptions.audience`: string. Required unless `shouldPerformJwtCheck` is `false`. The Auth0 API identifier (e.g. `https://your-api.example.com`).
- `authOptions.scopes`: array. Optional. Every scope listed must be in the token's `scope`, otherwise the response is `403` with `error="insufficient_scope"`.
- `authOptions.shouldPerformJwtCheck`: boolean or a function. If a function, it should return `true` if the request needs a token, `false` otherwise. `false` turns off token checks for the resource. Defaults to checking.
- `authOptions.nojwtCheckRoutes`: array of regex strings matched against the URL. Defaults to `["/healthcheck"]`.

#### Token verification

Tokens must be RS256, signed by a key from the tenant JWKS, with an unexpired `exp`, an `iat`, `aud` containing the resource's `audience`, and `iss` matching the tenant's OIDC discovery document (`https://<auth0Domain>/`).

On failure the server responds per RFC 6750:

- No `Authorization` header: `401`, `WWW-Authenticate: Bearer`
- Malformed `Authorization` header: `400`, `error="invalid_request"`
- Token fails verification (bad signature, expired, wrong `aud` or `iss`): `401`, `error="invalid_token"`
- Missing a required scope: `403`, `error="insufficient_scope"`

Verification errors use the plugin's `{ error, error_description }` body.

### Migrating from 6.x

The module now exports `{ createServer, routesWithAuth }` instead of a function. `auth0Domain`, `audience`, `shouldPerformJwtCheck` and `nojwtCheckRoutes` move from `createServer` to `routesWithAuth`, and routes that need a token go inside a resource:

```js
// 6.x
const server = createServer({ auth0Domain, audience, shouldPerformJwtCheck });
server.register(require("./routes"));

// 7.x
const server = createServer();
server.register(
  routesWithAuth(
    { auth0Domain, audience, shouldPerformJwtCheck },
    require("./routes")
  )
);
```

With `shouldPerformJwtCheck: false` in 6.x, just register routes on the server.
