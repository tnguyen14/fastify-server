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

    // Extra protected resources, each with its own audience and required
    // scopes, matched by route path prefix. The Auth0 plugin takes one
    // audience per registration, so each one is registered in its own
    // encapsulated context and its requireAuth handler is kept here.
    const resources = (options.resources || []).map((resource) => {
      if (!/^\/[^/]/.test(resource.prefix || "")) {
        throw new Error(
          "resources[].prefix must start with / and name a path, e.g. /mcp"
        );
      }
      if (!resource.audience) {
        throw new Error("resources[].audience is required");
      }
      return { ...resource, prefix: resource.prefix.replace(/\/+$/, "") };
    });
    for (const resource of resources) {
      server.register(async (child) => {
        child.register(fastifyAuth0Api, pluginOptions(resource.audience));
        // Each registration builds its own verifier for resource.audience.
        // child.requireAuth only exists once the plugin above has loaded,
        // so grab it (with this resource's scopes) in after().
        child.after(() => {
          resource.requireAuth = child.requireAuth({ scopes: resource.scopes });
        });
      });
    }

    // The preValidation hook below runs for every route. This picks the
    // resource whose prefix covers the matched route path (e.g. /mcp or
    // /mcp/:id, but not /mcpx), or undefined for the default audience.
    function findResource(request) {
      const route = request.routeOptions.url;
      if (!route) {
        return undefined;
      }
      return resources.find(
        ({ prefix }) => route === prefix || route.startsWith(`${prefix}/`)
      );
    }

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
      const resource = findResource(request);
      if (resource) {
        return resource.requireAuth(request, reply);
      }
      requireAuth = requireAuth || server.requireAuth();
      return requireAuth(request, reply);
    });
  }
  return server;
}

module.exports = createServer;
