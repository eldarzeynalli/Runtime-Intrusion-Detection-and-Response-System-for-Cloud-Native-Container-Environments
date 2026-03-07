# response-engine/Dockerfile
# Multi-stage build for the Go response engine.

# ---- builder ----
FROM golang:1.22-alpine AS builder

WORKDIR /src

# Download dependencies first (layer caching)
COPY response-engine/go.mod response-engine/go.sum ./
RUN go mod download

# Copy source
COPY response-engine/ ./

# Build static binary (CGO disabled for minimal image)
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-w -s" -o /ids-response-engine ./cmd/...

# ---- runtime ----
FROM scratch AS runtime

# Copy CA certificates (for HTTPS calls if needed)
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Copy binary
COPY --from=builder /ids-response-engine /ids-response-engine

# Non-root UID (scratch image has no useradd, set in K8s securityContext)
USER 1000

EXPOSE 9000

ENTRYPOINT ["/ids-response-engine"]
CMD ["--listen=:9000", "--config=/etc/ids/policy.yaml"]
