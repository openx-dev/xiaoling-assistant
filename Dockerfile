# syntax=docker/dockerfile:1
# ==============================================================================
# Stage 1: Pure-Go Static Builder (Zero CGO)
# ==============================================================================
FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/musegrokd ./cmd/musegrokd

# ==============================================================================
# Stage 2: Minimal Hardened Multi-Tenant Runtime
# ==============================================================================
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && mkdir -p /data \
    && chmod 0700 /data

ENV TZ=Asia/Shanghai \
    XIAOLING_DEPLOY_MODE=cloud

COPY --from=builder /out/musegrokd /usr/local/bin/musegrokd

VOLUME ["/data"]
EXPOSE 18765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:18765/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/musegrokd"]
CMD ["-mode", "cloud", "-listen", "0.0.0.0:18765", "-root", "/data"]
