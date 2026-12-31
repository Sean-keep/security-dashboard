# Stage 1: build the SPA from source (reproducible — no prebuilt dist/ needed).
FROM node:20-alpine AS build
WORKDIR /app
# lock 必须与 package.json 同步：只用 npm ci，不回退 npm install
# （回退会掩盖 lock 不同步，评审 P0-1）。lock 缺失/不同步时构建
# 直接失败，而不是悄悄装出一套没审过的依赖版本。
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# Stage 2: serve the built assets with nginx.
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
# busybox wget is available in the nginx:alpine image (curl is not).
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD wget -qO- http://127.0.0.1/ >/dev/null 2>&1 || exit 1
CMD ["nginx", "-g", "daemon off;"]
