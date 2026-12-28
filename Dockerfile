FROM node:24-alpine AS ui
WORKDIR /app/web
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/ .
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY --from=ui /app/web/dist web/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /socksrouter .

FROM alpine:3.23
RUN mkdir /data && chown 10001:10001 /data
COPY --from=build /socksrouter /usr/local/bin/socksrouter
USER 10001:10001
ENV DATA_DIR=/data WEB_ADDR=:8080 SOCKS_ADDR=:1080
EXPOSE 8080 1080
HEALTHCHECK --interval=30s --timeout=4s --start-period=5s CMD wget -qO- http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["socksrouter"]
