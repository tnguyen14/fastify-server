const fastify = require("fastify");
const fastifyAuth0Api = require("@auth0/auth0-fastify-api").default;
const fastifySensible = require("@fastify/sensible");
const fastifyCors = require("@fastify/cors");
const isCallable = require("is-callable");
const qs = require("qs");

function createServer(options) {
  if (!options) {
    throw new Error("options cannot be empty");
  }
  const fastifyOptions = {
    logger: options.logger || {},
    routerOptions: {
      ignoreTrailingSlash: options.ignoreTrailingSlash || true,
      querystringParser: (str) => qs.parse(str),
    },
  };

  const nojwtCheckRoutes = options.nojwtCheckRoutes || ["/healthcheck"];
  const allowedOrigins = options.allowedOrigins || [];

  const server = fastify(fastifyOptions);

  server.register(fastifySensible);
  server.register(fastifyCors, {
    origin: allowedOrigins,
    // @fastify/cors 11 defaults to GET,HEAD,POST, which fails
    // browser preflights for PUT, PATCH and DELETE
    methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"],
  });

  if (options.shouldPerformJwtCheck != false) {
    if (!options.auth0Domain) {
      throw new Error("auth0Domain is required");
    }
    if (!options.audience) {
      throw new Error("audience is required");
    }

    // Verifies RS256 signature against the tenant JWKS, and requires
    // aud (options.audience), iss (from OIDC discovery), exp and iat.
    const pluginOptions = (audience) => ({
      domain: options.auth0Domain,
      audience,
      algorithms: ["RS256"],
      // DPoP (RFC 9449) binds a token to a client-held key, sent as
      // "Authorization: DPoP <token>" plus a signed DPoP proof header.
      // Our clients only send plain Bearer tokens, so turn it off.
      dpop: { mode: "disabled" },
    });
    server.register(fastifyAuth0Api, pluginOptions(options.audience));

    // A route's config carries the requireAuth of the resource it was
    // registered under (see registerResource). Routes without one use the
    // default audience.
    const kRequireAuth = Symbol("requireAuth");

    // Registers `plugin` in its own encapsulated context whose routes are
    // verified against `audience` (and must carry every scope in `scopes`)
    // instead of options.audience. The Auth0 plugin takes one audience per
    // registration, so each resource registers its own copy.
    server.decorate("registerResource", function registerResource(
      resource,
      plugin,
      pluginOpts
    ) {
      if (!resource || !resource.audience) {
        throw new Error("registerResource: audience is required");
      }
      return this.register(async (child) => {
        await child.register(fastifyAuth0Api, pluginOptions(resource.audience));
        const requireAuth = child.requireAuth({ scopes: resource.scopes });
        // Tag every route registered in this context (and below it)
        // so the preValidation hook knows which verifier to use.
        child.addHook("onRoute", (routeOptions) => {
          routeOptions.config = {
            ...routeOptions.config,
            [kRequireAuth]: requireAuth,
          };
        });
        await child.register(plugin, pluginOpts);
      });
    });

    let requireAuth;
    server.addHook("preValidation", async (request, reply) => {
      if (options.shouldPerformJwtCheck != undefined) {
        if (isCallable(options.shouldPerformJwtCheck)) {
          if (!options.shouldPerformJwtCheck(request)) {
            return;
          }
        }
        if (!options.shouldPerformJwtCheck) {
          return;
        }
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
      const resourceAuth =
        request.routeOptions.config &&
        request.routeOptions.config[kRequireAuth];
      if (resourceAuth) {
        return resourceAuth(request, reply);
      }
      requireAuth = requireAuth || server.requireAuth();
      return requireAuth(request, reply);
    });
  } else {
    // No JWT checks at all: resources are plain plugins.
    server.decorate("registerResource", function registerResource(
      resource,
      plugin,
      pluginOpts
    ) {
      return this.register(plugin, pluginOpts);
    });
  }
  return server;
}

module.exports = createServer;
