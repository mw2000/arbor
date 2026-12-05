# Tessera POSIX log (C2SP tlog-tiles) for local Arbor examples and tests.
#
# Builds Tessera's conformance personality, which serves a file-backed tile
# log at /checkpoint and /tile/ and accepts entries with POST /add.
#
#   docker build -f etc/docker/tessera.Dockerfile -t arbor-tessera etc/docker
FROM golang:1.26-alpine AS builder

ARG TESSERA_REVISION=8b3def5ab0507e52ff7480d1418a052230d09964
RUN apk add --no-cache git
WORKDIR /build
RUN git init -q . \
    && git remote add origin https://github.com/transparency-dev/tessera \
    && git fetch -q --depth 1 origin "${TESSERA_REVISION}" \
    && git checkout -q FETCH_HEAD
RUN CGO_ENABLED=0 go build -o /conformance-posix ./cmd/conformance/posix

FROM alpine:3.21
COPY --from=builder /conformance-posix /conformance-posix
ENTRYPOINT ["/conformance-posix"]
