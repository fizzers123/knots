# EXTERNAL(Docker Engine 24): its built-in Dockerfile frontend takes only an octal COPY --chmod, which folders get too, so every copied tree is normalised by chmod -R u=rwX,go=rX in a build stage
FROM node:22.23.3-trixie-slim AS context
COPY apps/web /context/apps/web
COPY packages/contracts-ts /context/packages/contracts-ts
RUN chmod -R u=rwX,go=rX /context

FROM node:22.23.3-trixie-slim AS build
RUN npm install --global pnpm@12.13.0
WORKDIR /src
COPY --chmod=0644 package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY --chmod=0644 apps/web/package.json apps/web/
COPY --chmod=0644 packages/contracts-ts/package.json packages/contracts-ts/
COPY --chmod=0644 e2e/package.json e2e/
RUN pnpm install --frozen-lockfile
COPY --from=context /context/apps/web apps/web
COPY --from=context /context/packages/contracts-ts packages/contracts-ts
RUN pnpm --filter @vibesoar/web build

FROM nginxinc/nginx-unprivileged:1.31.7-alpine
COPY --chmod=0644 infra/docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/apps/web/dist /usr/share/nginx/html
EXPOSE 8080
