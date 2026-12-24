const Fastify = require("fastify");
const auth0FastifyApi = require("@auth0/auth0-fastify-api").default;
const fastifySensible = require("@fastify/sensible");
const fastifyCors = require("@fastify/cors");
const isCallable = require("is-callable");
const qs = require("qs");

// createServer's auth0Domain, read by routesWithAuth. Child contexts
// inherit it, so resources don't have to repeat the tenant.
const kAuth0Domain = Symbol("auth0Domain");

function createServer(options = {}) {
  const fastifyOptions = {
    logger: options.logger || {},
    routerOptions: {
      ignoreTrailingSlash: options.ignoreTrailingSlash || true,
      querystringParser: (str) => qs.parse(str),
    },
  };

  const server = Fastify(fastifyOptions);
  server[kAuth0Domain] = options.auth0Domain;

  server.register(fastifySensible);
  server.register(fastifyCors, {
    origin: options.allowedOrigins || [],
    // @fastify/cors 11 defaults to GET,HEAD,POST, which fails
    // browser preflights for PUT, PATCH and DELETE
    methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"],
  });

  return server;
}

// Returns a Fastify plugin. Register it on the server, and every route
// that `routes` registers (including nested plugins) requires a token
// issued for `authOptions.audience`. Routes outside it have no token check.
//
//   server.register(
//     routesWithAuth({ audience, scopes: ["read:list"] }, async (mcp) => {
//       mcp.post("/mcp", handler);
//     })
//   );
//
// The Auth0 plugin takes one audience per registration, so each resource
// registers its own copy in its own encapsulated context.
function routesWithAuth(authOptions, routes) {
  if (!authOptions) {
    throw new Error("routesWithAuth: authOptions cannot be empty");
  }
  if (typeof routes != "function") {
    throw new Error("routesWithAuth: routes must be a Fastify plugin");
  }
  const checkJwt = authOptions.shouldPerformJwtCheck != false;
  if (checkJwt && !authOptions.audience) {
    throw new Error("routesWithAuth: audience is required");
  }
  const nojwtCheckRoutes = authOptions.nojwtCheckRoutes || ["/healthcheck"];

  return async function routesWithAuthPlugin(fastify, routesOptions) {
    if (checkJwt) {
      const domain = fastify[kAuth0Domain];
      if (!domain) {
        throw new Error("routesWithAuth: createServer needs auth0Domain");
      }
      // Verifies RS256 signature against the tenant JWKS, and requires
      // aud (authOptions.audience), iss (from OIDC discovery), exp and iat.
      await fastify.register(auth0FastifyApi, {
        domain,
        audience: authOptions.audience,
        algorithms: ["RS256"],
        // DPoP (RFC 9449) binds a token to a client-held key, sent as
        // "Authorization: DPoP <token>" plus a signed DPoP proof header.
        // Our clients only send plain Bearer tokens, so turn it off.
        dpop: { mode: "disabled" },
      });
      // Every scope listed must be in the token's scope claim, otherwise
      // 403 insufficient_scope.
      const requireAuth = fastify.requireAuth({ scopes: authOptions.scopes });

      fastify.addHook("preValidation", async (request, reply) => {
        if (
          isCallable(authOptions.shouldPerformJwtCheck) &&
          !authOptions.shouldPerformJwtCheck(request)
        ) {
          return;
        }
        // Routes that never need a token (default: /healthcheck). Unlike
        // shouldPerformJwtCheck, which consumers pass in, this list has a
        // default so health checks work without any configuration.
        if (
          nojwtCheckRoutes.some((route) => request.url.match(new RegExp(route)))
        ) {
          return;
        }
        // @auth0/auth0-fastify-api's requireAuth() answers a missing token
        // with 400 invalid_request.
        // RFC 6750 (and MCP clients) expect 401 with a bare Bearer challenge.
        if (!request.headers.authorization) {
          reply.header("WWW-Authenticate", "Bearer");
          return reply.unauthorized(
            "No Authorization was found in request.headers"
          );
        }
        return requireAuth(request, reply);
      });
    }
    // Load the caller's routes inside this context, so the hook above
    // applies to them. Callers register only routesWithAuth(...), never
    // `routes` directly, which would put them outside this context.
    await fastify.register(routes, routesOptions);
  };
}

module.exports = { createServer, routesWithAuth };
