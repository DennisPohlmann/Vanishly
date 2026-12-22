# Third-party licenses

Vanishly is licensed under GPL-3.0-or-later (see [LICENSE](LICENSE)). It uses the
components below; their licenses are compatible with the GPL. The full license
texts ship with each package in `node_modules/<package>/LICENSE`.

## Directly used

| Component | Version | License | Use |
|---|---|---|---|
| [Express](https://expressjs.com) | 5.3.0 | MIT | HTTP server and routing |
| [node-redis](https://github.com/redis/node-redis) | 6.4.0 | MIT | Redis client |
| [Scalar API Reference](https://github.com/scalar/scalar) (@scalar/api-reference) | 1.89.0 | MIT | API documentation page `/api`; its browser bundle is shipped as `vendor/scalar.js` |
| [openid-client](https://github.com/panva/openid-client) | 6.9.1 | MIT | sign-in with OpenID Connect (optional, `AUTH_PROVIDER`) |
| [jose](https://github.com/panva/jose) | 6.3.1 | MIT | checks API bearer tokens (optional, `AUTH_API_AUDIENCE`) |
| [express-rate-limit](https://github.com/express-rate-limit/express-rate-limit) | 8.7.6 | MIT | rate-limit middleware; counts in Redis through `src/ratelimit.js` |
| [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server) (docker-compose/standalone/docker-compose.auth-test.yml, separate container) | 8.1.0 | MIT | test login server, only for trying the sign-in locally; not part of the image |
| [Keycloak](https://www.keycloak.org) (docker-compose/keycloak/, separate container) | 26.8 | Apache-2.0 | example login server with demo users, only for trying sign-in, recipients and groups locally; not part of the image |
| [Node.js](https://nodejs.org) (the `node` binary, copied from the `node:26-alpine` image) | 26 LTS | MIT and others | runtime |
| [Alpine Linux](https://alpinelinux.org) (container base image, with libstdc++ and libatomic for node) | | various (GPL-2.0, MIT, ...) | container OS |
| [Redis](https://redis.io) (docker compose and Helm chart, separate container) | 8 | RSALv2 / SSPLv1 / AGPLv3 (tri-license) | storage; runs as its own service, not linked into Vanishly |

`vendor/scalar.js` is built from the development package by `npm run vendor`, without the web fonts that Scalar loads from its own servers. It bundles the packages Scalar needs in the browser (Vue and others, under MIT, BSD, ISC and Apache-2.0 licenses); their notices are in the bundle and in the [Scalar repository](https://github.com/scalar/scalar).

## Client libraries and command line client (`clients/`)

| Component | Version | License | Use |
|---|---|---|---|
| [Go](https://go.dev) standard library and runtime | 1.27 | BSD-3-Clause | compiled into the command line binaries on `/downloads` |
| [golang.org/x/term](https://pkg.go.dev/golang.org/x/term) | 0.49.0 | BSD-3-Clause | passphrase prompt without echo (`--ask`); compiled into the binaries |
| [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) | 0.51.0 | BSD-3-Clause | needed by x/term; compiled into the binaries |
| [cryptography](https://cryptography.io) (Python package, not shipped) | >= 42 | Apache-2.0 or BSD-3-Clause | AES-GCM, PBKDF2, HKDF of the Python client |
| [JUnit](https://junit.org) (tests only) | 6.1.3 | EPL-2.0 | tests of the Java client |

The other libraries use only their language's standard library.

## All production npm packages (`npm ls --omit=dev --all`)

### BSD-3-Clause (1)

qs 6.17.2

### ISC (4)

inherits 2.0.4, once 1.4.0, setprototypeof 1.2.0, wrappy 1.0.2

### MIT (71)

@redis/bloom 6.4.0, @redis/client 6.4.0, @redis/json 6.4.0, @redis/search 6.4.0, @redis/time-series 6.4.0, accepts 2.0.0, body-parser 2.4.0, bytes 3.1.2, call-bind-apply-helpers 1.0.2, call-bound 1.0.4, content-disposition 2.0.1, content-type 2.1.0, cookie 0.7.2, cookie-signature 1.2.2, debug 4.4.3, depd 2.0.0, dunder-proto 1.0.1, ee-first 1.1.1, encodeurl 2.0.3, es-define-property 1.0.1, es-errors 1.3.0, es-object-atoms 1.1.2, escape-html 1.0.3, etag 1.8.1, express 5.3.0, express-rate-limit 8.7.6, finalhandler 2.1.1, forwarded 0.2.0, fresh 2.0.0, function-bind 1.1.2, get-intrinsic 1.3.0, get-proto 1.0.1, gopd 1.2.0, has-symbols 1.1.0, hasown 2.0.4, http-errors 2.0.1, iconv-lite 0.7.3, ip-address 10.7.7, ipaddr.js 1.9.1, is-promise 4.0.0, jose 6.3.1, math-intrinsics 1.1.0, media-typer 1.1.1, merge-descriptors 2.0.0, mime-db 1.54.0, mime-types 3.0.2, ms 2.1.3, negotiator 1.1.0, oauth4webapi 3.8.9, object-inspect 1.14.0, on-finished 2.4.2, openid-client 6.9.1, parseurl 1.3.3, path-to-regexp 8.4.2, proxy-addr 2.0.8, range-parser 1.3.0, raw-body 3.0.2, redis 6.4.0, router 2.3.0, safer-buffer 2.1.2, send 1.2.1, serve-static 2.2.1, side-channel 1.1.1, side-channel-list 1.0.1, side-channel-map 1.0.1, side-channel-weakmap 1.0.2, statuses 2.0.2, toidentifier 1.0.1, type-is 2.1.0, unpipe 1.0.0, vary 1.1.2
