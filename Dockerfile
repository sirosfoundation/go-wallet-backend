# syntax=docker/dockerfile:1

# Local wallet-private-data source for go.work builds. Empty by default;
# filled with: --build-context privatedata=../wallet-private-data/server
FROM scratch AS privatedata

# Build stage
FROM golang:1.27-alpine AS builder

WORKDIR /app

# Install git for fetching dependencies
RUN apk add --no-cache git ca-certificates

# Build arguments for versioning and source control
ARG VERSION=dev
ARG COMMIT=unknown
ARG GIT_REF=

# If GIT_REF is provided, clone from that ref instead of using local context
# Otherwise, use the local COPY approach for standard builds
RUN if [ -n "$GIT_REF" ]; then \
        echo "Building from git ref: $GIT_REF" && \
        git clone https://github.com/sirosfoundation/go-wallet-backend.git /tmp/repo && \
        cd /tmp/repo && \
        git checkout "$GIT_REF" && \
        cp -r /tmp/repo/* /app/ && \
        rm -rf /tmp/repo; \
    fi

# Copy local source (these will be overwritten if GIT_REF was used)
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# go.work points at ../wallet-private-data/server, i.e. /wallet-private-data/server here.
COPY --from=privatedata . /wallet-private-data/server/
RUN if [ -f go.work ] && [ ! -f /wallet-private-data/server/go.mod ]; then \
        echo "go.work needs wallet-private-data: build with --build-context privatedata=../wallet-private-data/server (make docker-build does this)" >&2; \
        exit 1; \
    fi

# Build with version information
RUN CGO_ENABLED=0 GOOS=linux go build -tags nomsgpack \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o server ./cmd/server

# Runtime stage
FROM gcr.io/distroless/static-debian12

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/server /app/server
COPY --from=builder /app/configs /app/configs
COPY --from=builder /app/rules /app/rules

USER 65532:65532

# Expose port
EXPOSE 8080

# Run
ENTRYPOINT ["/app/server"]
