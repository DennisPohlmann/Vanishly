# Vanishly - container image.
#
#   docker build -t vanishly .
#   docker run -d --name vanishly -p 127.0.0.1:3000:3000 \
#     -e REDIS_URL=redis://redis:6379 vanishly
#
# Or everything with Redis: docker compose up -d (docker-compose/standalone/).
# All settings are environment variables, see .env.example.

# Node.js on Alpine for the build, plain Alpine for the image (only the node
# binary is copied over: no npm, no C headers). Both pinned by digest, so
# Dependabot can update them; both tags must name the same Alpine release.
# Pure JavaScript, no native modules.
FROM node:26-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build
ENV NPM_CONFIG_UPDATE_NOTIFIER=false
WORKDIR /src
COPY package.json package-lock.json ./
COPY scripts ./scripts
# All packages for vendor/scalar.js (the API reference page), then only the
# production ones remain for the image.
RUN npm ci --ignore-scripts \
 && npm run vendor \
 && npm prune --omit=dev --ignore-scripts \
 && find node_modules -type f \( -name '*.map' -o -name '*.d.ts' -o -name '*.d.mts' -o -name '*.d.cts' \) -delete \
 && find node_modules -type d -empty -delete

# The command line clients for /downloads (clients/go/build.sh), built
# reproducibly: the same version and Go release give the same bytes, so the
# files in the image have the checksums of the ones build.yml signs for the
# GitHub release (and that job checks it). Pinned by digest like Node.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS clients
ARG VERSION=dev
WORKDIR /src
COPY VERSION ./
COPY clients/go ./clients/go
RUN cd clients/go && go mod download && ./build.sh /out "$VERSION"

# Only the binaries, for `docker buildx build --target clients-out --output
# type=local` (build.yml): exporting the stage above would copy the whole Go
# image, whose read-only module cache the export cannot write.
FROM scratch AS clients-out
COPY --from=clients /out /

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ARG VERSION=dev
LABEL org.opencontainers.image.title="vanishly" \
      org.opencontainers.image.description="Vanishly - one-time secrets, end-to-end encrypted, stored in Redis" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}"
WORKDIR /app
# Alpine security updates newer than the base image, the C++ libraries node
# needs (as in the Node image) and its user node (1000:1000).
COPY --from=build /usr/local/bin/node /usr/local/bin/node
RUN apk upgrade --no-cache \
 && apk add --no-cache libstdc++ libatomic \
 && addgroup -g 1000 node && adduser -u 1000 -G node -s /bin/sh -D node \
 && node --version \
 && mkdir -p /var/lib/vanishly/templates /var/lib/vanishly/translations
ENV NODE_ENV=production \
    VANISHLY_VERSION=${VERSION} \
    HOST=0.0.0.0 \
    PORT=3000 \
    TEMPLATE_DIR=/var/lib/vanishly/templates \
    LANG_TRANSLATIONS_DIR=/var/lib/vanishly/translations
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/vendor ./vendor
COPY package.json VERSION LICENSE THIRD-PARTY-LICENSES.md ./
COPY src ./src
COPY public ./public
COPY views ./views
COPY translations ./translations
COPY openapi ./openapi
COPY templates ./templates
COPY --from=clients /out ./downloads
# Own templates: mount a folder at /var/lib/vanishly/templates (read-only);
# own or extra translations (fr.json, ...) at /var/lib/vanishly/translations.
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD node -e "const e=process.env,f=require('node:fs'),t=!!e.TLS_CERT_FILE,m=t&&!!e.TLS_CA_FILE;require(t?'node:https':'node:http').get({host:'127.0.0.1',port:e.PORT||3000,path:'/healthz',rejectUnauthorized:false,timeout:4000,...(m&&{cert:f.readFileSync(e.TLS_CERT_FILE),key:f.readFileSync(e.TLS_KEY_FILE),passphrase:e.TLS_KEY_PASSPHRASE_FILE&&f.readFileSync(e.TLS_KEY_PASSPHRASE_FILE,'utf8').split(/\\r?\\n/)[0]})},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1)).on('timeout',()=>process.exit(1))"
CMD ["node", "src/server.js"]
