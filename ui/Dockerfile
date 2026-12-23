# SPDX-License-Identifier: Apache-2.0
# OpenWAF for Traefik - optional web UI: the built app served by unprivileged nginx, which also proxies /api/ to the
# backend through its Unix sockets in /run/openwaf (a volume shared with the backend only). Base images pinned by digest (updated by dependabot); the
# build stage runs on the build platform (its output is static files).
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build
WORKDIR /ui
COPY package.json package-lock.json .npmrc ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build

FROM nginx/nginx-unprivileged:1.30-alpine@sha256:4d4a6da0f8f556d28219a23cf9560936a6c340575989adb5446e56847bf74829
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /ui/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
# nginx directly (the image's entrypoint scripts edit config files, which a read-only file system does not allow)
ENTRYPOINT ["nginx", "-g", "daemon off;"]
CMD []
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
