# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG BUILD_TIME=
RUN BUILD_TIME="${BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}" && \
    CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X gogogo/internal/cli.Version=${VERSION} -X gogogo/internal/cli.BuildTime=${BUILD_TIME}" \
    -o /out/gogogo ./cmd/gogogo

FROM scratch
COPY --from=build /out/gogogo /gogogo
# Numeric non-root user; certificate files must be readable by this UID.
USER 65532:65532
EXPOSE 7000/tcp 7000/udp
ENTRYPOINT ["/gogogo"]
CMD ["server", "--help"]
