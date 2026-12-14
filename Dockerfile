# Build with: docker build --build-arg APP=user-app .
FROM node:22-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates
WORKDIR /repo
ENV NEXT_TELEMETRY_DISABLED=1
COPY . .
RUN npm ci
ARG APP=user-app
RUN npm run build -- --filter="$APP" && mkdir -p "apps/$APP/public"

FROM node:22-slim AS run
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates
WORKDIR /repo
ARG APP=user-app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 APP=$APP
COPY --from=build /repo/apps/$APP/.next/standalone ./
COPY --from=build /repo/apps/$APP/.next/static ./apps/$APP/.next/static
COPY --from=build /repo/apps/$APP/public ./apps/$APP/public
USER node
CMD ["sh", "-c", "node apps/$APP/server.js"]
