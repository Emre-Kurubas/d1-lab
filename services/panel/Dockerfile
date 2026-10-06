FROM node:24-slim AS build
WORKDIR /app
COPY services/panel/package.json services/panel/package-lock.json ./
RUN npm ci
COPY services/panel/tsconfig.json services/panel/index.html ./
COPY services/panel/src ./src
ARG VITE_AHP_URL=ws://localhost:8080
ENV VITE_AHP_URL=$VITE_AHP_URL
RUN npm run build

FROM nginxinc/nginx-unprivileged:alpine
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
