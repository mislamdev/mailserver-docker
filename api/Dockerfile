# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mail-control-api ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
  && adduser -D -H -u 10001 apiuser \
  && mkdir -p /var/lib/mail-api \
  && chown -R apiuser:apiuser /var/lib/mail-api

COPY --from=builder /out/mail-control-api /usr/local/bin/mail-control-api
COPY openapi/openapi.yaml /etc/mail-api/openapi.yaml

USER apiuser
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/mail-control-api"]
