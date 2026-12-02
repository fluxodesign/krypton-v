# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e

# ---------------------------------------------------------------------------
# Build stage
# ---------------------------------------------------------------------------
# Base images are pinned by digest, so a rebuild cannot silently pick up a changed
# image; the tag is for people. Update both together (docs/BOOKLET.md §8.4).
FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS build

# The toolchain in the image is the one that builds, whatever go.mod says: with the
# default (auto), a go.mod newer than the image's Go made `go` quietly download a
# different toolchain at build time, which the digest above does not pin. If go.mod
# gets ahead of the image, the build fails and the digest is updated.
# The digest is golang 1.27.4: 1.27.3 was needed for GO-2026-6809 (crypto/x509), and
# 1.27.4 for GO-2026-6859 (net/http).
ENV GOTOOLCHAIN=local
# Not a workspace build: a go.work in the context (.dockerignore leaves them out, but this is
# the one that cannot be forgotten) would replace modules with directories, and what is built
# would not be what go.sum pins. Set for `go mod download` and `go build` alike. There is no -workfile flag.
ENV GOWORK=off

WORKDIR /src

# Resolve dependencies first so editing Go sources doesn't invalidate the
# download layer.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

# CGO_ENABLED=0 gives fully static binaries: kryptonkv's tree (badger, ristretto,
# klauspost/compress) is pure Go, so the runtime stage needs no libc at all.
# -mod=readonly ignores any vendor/ directory that slipped into the build context
# and, unlike -mod=mod, refuses to touch go.mod/go.sum: what is built is what
# go.sum pins. -buildvcs=false because the image has no git; the version and
# commit come in as build arguments instead (make image / docker-compose.yml),
# and are checked here before they reach the linker.
# ./cmd/... also builds kryptonkv-cli, which the container uses to health-check
# itself over gRPC without shipping a separate probe binary.
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    case "${VERSION}" in ''|*[!A-Za-z0-9._+~/-]*) echo "invalid VERSION build argument" >&2; exit 1;; esac; \
    case "${COMMIT}" in *[!0-9a-f]*) echo "invalid COMMIT build argument" >&2; exit 1;; esac; \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -mod=readonly -buildvcs=false -trimpath \
      -ldflags="-s -w -X github.com/fluxodesign/krypton-v/internal/version.Version=${VERSION} -X github.com/fluxodesign/krypton-v/internal/version.Commit=${COMMIT}" \
      -o /out/ ./cmd/...

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8

# tzdata is not needed; ca-certificates is only pulled in because badger's
# temp-dir probe and future TLS work both benefit, and it costs ~700kB.
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 kryptonkv \
    && adduser -S -u 10001 -G kryptonkv -H -h /data kryptonkv \
    && mkdir -p /data /keys \
    && chown kryptonkv:kryptonkv /data /keys \
    && chmod 0750 /data \
    && chmod 0700 /keys

COPY --from=build /out/kryptonkv-server /out/kryptonkv-cli /usr/local/bin/

# Two writable paths, deliberately on separate volumes: /data holds the
# databases (/data/store) and /keys the key material that decrypts the secure
# ones (cvc-key.pem, or cvc-kms-key.json). Kept together, one stolen backup or
# volume snapshot of /data is as good as the live system, which is what
# docs/SECURITY.md hardening item 2 says to avoid. Back them up separately
# (docs/BACKUP.md) and mount both: a secure database is unrecoverable without
# the keys. For an unwrapped key to be worth less to a thief, also give the
# server an operator secret (KRYPTONKV_KEYRING_SECRET_FILE) or --kms-config.
ENV KRYPTONKV_ADDR=127.0.0.1:50051

USER kryptonkv:kryptonkv
WORKDIR /data

EXPOSE 50051

# The server installs its own SIGTERM handler, so it is safe as PID 1.
STOPSIGNAL SIGTERM

# The bundled CLI speaks the real gRPC API, so a passing check means the service layer answers, not merely that the port
# is open: the check docker-compose.yml has, so that `docker run` without compose has it too.
# It reaches the server at KRYPTONKV_ADDR and presents KRYPTONKV_PASSWORD or KRYPTONKV_PASSWORD_FILE if the container has one; with
# --tls-grpc it needs the CLI's TLS flags, which a HEALTHCHECK of this form does not give, so override it then.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/kryptonkv-cli", "-timeout", "3s", "ping"]

# Flags live in CMD so `docker run <image> --listen :6000` overrides them.
ENTRYPOINT ["/usr/local/bin/kryptonkv-server"]
CMD ["--listen", ":50051", "--store-path", "/data/store", "--key-path", "/keys"]
