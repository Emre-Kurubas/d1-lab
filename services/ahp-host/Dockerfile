FROM node:24-slim AS build
WORKDIR /app
COPY services/ahp-host/package.json services/ahp-host/package-lock.json ./
RUN npm ci
COPY services/ahp-host/tsconfig.json ./
COPY services/ahp-host/src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24-slim
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY services/ahp-host/package.json ./
COPY contracts /contracts
USER node
CMD ["node", "dist/index.js"]
