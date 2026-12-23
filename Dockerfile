# Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
# SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

# Multi-stage build of the EUDI registrar.
# No private key or secret is copied into the image.

# The builder tag matches the toolchain line of go.mod (patched standard library).
#
# Images are referenced by tag. For a release build, pin each one by digest so that the
# build is reproducible and a moved tag cannot change it: look the digest up with
#   docker buildx imagetools inspect golang:1.26.12-alpine
# and write FROM golang:1.26.12-alpine@sha256:<digest> (same for alpine below), then
# update the digest when the base image is updated on purpose. (The tags are not pinned in this
# file because a digest cannot be read without pulling the image, and a digest read on one
# machine may be that of one platform only: pin the multi-platform index digest.)
FROM golang:1.26.12-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ cmd/
COPY pkg/ pkg/
# The TS5 schema is embedded in the binary (spec/ts5/embed.go).
COPY spec/ts5/ spec/ts5/

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o registrar ./cmd/server

FROM alpine:3.23

WORKDIR /app

# ca-certificates: TLS towards the identity providers, the catalogue and SMTP.
# No tzdata (times are UTC) and no openssl (the certificate text view falls back to Go).
RUN apk add --no-cache ca-certificates

# Unprivileged runtime user
RUN addgroup -S -g 1000 registrar && adduser -S -u 1000 -G registrar registrar

COPY --from=builder --chmod=0755 /build/registrar /app/registrar

# The licence of the programme and the licences of the third-party code and assets it contains.
COPY LICENSE THIRD-PARTY-NOTICES.md /app/

# Demonstration seed dataset (the specification schemas are embedded in the binary)
COPY data/seed/wrp/ /app/seed/wrp/
COPY data/seed/users.json /app/seed/users.json

# The binary and the seed data stay owned by root and are not
# writable by the runtime user; only the data directory (a volume) is.
RUN chmod -R go-w /app && mkdir -p /app/data && chown registrar:registrar /app/data && chmod 0750 /app/data

USER 1000:1000

ENV PORT=8080 \
    REGISTRAR_DATA_DIR=/app/data \
    REGISTRAR_CA_DIR=/etc/registrar/pki

# REGISTRAR_PUBLIC_URL (the HTTPS address of the registrar) has no default: a
# production registrar refuses to start without it, and refuses a localhost one.

EXPOSE 8080

ENTRYPOINT ["/app/registrar"]
