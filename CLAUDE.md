# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

`@iobroker/webserver` is a TypeScript library (not a standalone adapter) for ioBroker adapters that provides HTTP/HTTPS server creation with automatic SSL/TLS certificate management, OAuth2 authentication, Keycloak SSO integration, and access control headers.

## Commands

```bash
npm run build        # Compile TypeScript: tsc -b tsconfig.build.json → build/
npm run lint         # ESLint on src/
npm test             # build, then mocha on test/**/*.test.js (OIDC single sign-on against a fake IdP)
```

## Architecture

All source lives in `src/`, compiled output goes to `build/`. The public API is exported from `src/index.ts`.

### Core Components

- **WebServer** (`src/lib/webServer.ts`) — Creates HTTP or HTTPS servers. Accepts an Express app and ioBroker adapter instance. For HTTPS, builds SNI contexts from ioBroker certificate collections with automatic reload on certificate changes.

- **HTTP/2 compat** (`src/lib/http2Compat.ts`) — Unless `http2: false` is set, the secure server is `http2.createSecureServer({ allowHTTP1: true })`. Express swaps the prototype of every request/response to its HTTP/1-based one, which breaks `Http2ServerRequest`/`Http2ServerResponse` (crashes the process on the first body read). `adaptHttp2Request()` pins the HTTP/2 prototype members (and HTTP/1-only members resolved via the HTTP/2 chain) onto each instance, fills `host` from `:authority`, adds a `transfer-encoding` hint for bodies without `content-length` (type-is/body-parser skip them otherwise), implements the HTTP/1-only `res._implicitHeader()` (express-session calls it when saving the session) and drops HTTP/1 connection headers on the response (Node throws on them out of `res.end()`). `createSecureServer()` in `webServer.ts` also closes open HTTP/2 sessions on `server.close()` — otherwise the close callback never fires.

- **CertificateManager** (`src/lib/certificateManager.ts`) — Reads/writes SSL certificate collections from ioBroker's `system.certificates` object. Supports subscribing to live certificate updates.

- **ACME challenge** (`src/lib/acmeChallenge.ts`) — Answers `GET /.well-known/acme-challenge/<token>` from the tokens the acme adapter publishes in `acme.*.info.httpChallenges`, so it no longer has to stop the adapter holding port 80. `WebServer` wraps the app with it by default (`acmeChallenge: false` opts out); `acmeChallengeMiddleware()` is the same for adapters building their own server. Only a published token is answered — anything else falls through to the app, so no application route is shadowed.

- **OAuth2Model** (`src/lib/oauth2-model.ts`) — Implements the `RefreshTokenModel` interface of `@node-oauth/oauth2-server`. Handles password-based auth with brute-force protection (escalating delays), multiple token extraction methods (Bearer, query param, cookie, Basic Auth), and session management via ioBroker's storage API. Access tokens default to 1 hour, refresh tokens to 30 days.

- **Session check** (`src/lib/userSession.ts`) — Every session holds a mark of the password at the login (`passwordMark`, a short hash of the salted hash in `common.password`). `OAuth2Model.getTokenInfo()` and `getRefreshToken()` refuse the token if the user is disabled or missing or the mark has changed. Always use `getTokenInfo()` to look up a token. `@iobroker/socket-classes` has its own copy of the check and must calculate the same mark.

- **OAuth2 Server** (`src/lib/oauth2.ts`) — Express route factory (`createOAuth2Server`) that wires up `/oauth/token`, `/sso`, `/sso-callback`, and `/logout` endpoints. Keycloak SSO uses JWT verification with JWKS. With `authorizationCode: true` it additionally wires up the authorization code flow below.

- **Authorization Code Flow** (`src/lib/oauth2-authcode.ts`) — Browser-based authorization code flow with PKCE (S256 only), plus RFC 8414 discovery, RFC 7591 dynamic client registration and RFC 7009 revocation. Deliberately **not** built on `@node-oauth/oauth2-server`: PKCE is optional there, and it knows neither client registration nor the resource binding, which MCP clients require. Token issuance still goes through `OAuth2Model.generateTokens()`, so the resulting tokens are indistinguishable from password-grant tokens apart from their client/resource binding. Renders its own dependency-free login and consent pages.

- **Client Store** (`src/lib/oauth2-clients.ts`) — Persists registered OAuth2 clients as ioBroker objects under `<adapter.namespace>.oauth.clients.*` (sessions would expire). Creates the folders `oauth` and `oauth.clients` above them with the first client; `repairFolders()` adds them at the start for clients of older versions. Validates redirect URIs: `https:` anywhere, `http:` only on loopback, private-use schemes for native apps.

- **Security Checker** (`src/lib/securityChecker.ts`) — `checkPublicIP()` validates a server port is not publicly accessible by querying the host's public IP and attempting a connection.

### Key Design Points

- The library expects an `ioBroker.Adapter` instance passed into constructors; types come from `@iobroker/types`.
- `express` is a **peer** concern — only `@types/express` is a devDependency, there is no runtime dependency on it. Anything needing request bodies must use `readRequestBody()` from `src/lib/utils.ts`, which falls back to reading the stream when the host adapter installed no body parser.
- Route order in `createOAuth2Server` matters: discovery/registration/revocation are registered **before** `app.use(model.authorize)` so they stay public, and `/oauth/authorize` **after** it so `req.user` is already resolved from the `access_token` cookie. `/sso` is in front of it (the login must work without credentials) but runs `model.authorize` as its own route middleware, because `method=register` may only be used by the user themselves or an administrator. `/sso-token` (only with `ssoHandoff: 'code'`) is in front of it too — the one-time code is the proof.
- The SSO builds its redirect URI and origin check from `getBaseUrl()` (`src/lib/utils.ts`), the same helper as the authorization code flow, so `baseUrl` fixes both behind a reverse proxy. Its `access_token` cookie is `sameSite: 'lax'`, not `strict`: the browser arrives via a cross-site redirect chain from the IdP, and a strict cookie would not be sent on the redirect back to the page.
- TypeScript strict mode is enabled. Target is ES2018, module system is CommonJS.
- Only the grants `password` and `refresh_token` go through `@node-oauth/oauth2-server`. The token route removes `scope` from the request first: the library refuses to renew a token if the client repeats the scope.
- If the user cannot be read from the database, `SecondFactor.isEnabled()` rejects and `OAuth2Model.checkLogin()` refuses the login. Never treat an unreadable user as one without a second factor.
- Releases use `@alcalzone/release-script` triggered by git tags (v-prefixed semver). The release script runs `npm run build` before committing.
