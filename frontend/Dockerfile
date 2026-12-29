# syntax=docker/dockerfile:1
# The Next.js console. It holds no secret; the only build input is the internal
# address of the API, because Next.js resolves its rewrites when it builds.

FROM node:22-bookworm-slim AS build
WORKDIR /srv/frontend
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
ARG BACKEND_URL=http://api:8000
RUN BACKEND_URL="$BACKEND_URL" NEXT_OUTPUT=standalone npm run build

FROM node:22-bookworm-slim
WORKDIR /srv/frontend
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
# Owned by root, so the running process cannot change its own code.
COPY --from=build /srv/frontend/.next/standalone ./
COPY --from=build /srv/frontend/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
