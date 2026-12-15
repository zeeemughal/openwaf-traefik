# SPDX-License-Identifier: Apache-2.0
# OpenWAF for Traefik - optional web UI: the built app served by unprivileged nginx, which also proxies /api/ to the
# backend through its Unix sockets in /run/openwaf (a volume shared with the backend only). Base images pinned by digest (updated by dependabot); the
# build stage runs on the build platform (its output is static files).
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS build
WORKDIR /ui
COPY package.json package-lock.json .npmrc ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.30-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /ui/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
# nginx directly (the image's entrypoint scripts edit config files, which a read-only file system does not allow)
ENTRYPOINT ["nginx", "-g", "daemon off;"]
CMD []
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
