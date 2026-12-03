# Runs tools/netsim/compare/compare.py: hikyaku, satmux, TUIC v5 and a direct
# connection over netsim's emulated paths. Build from the repository root; the
# container needs TUN and network namespaces, which --privileged grants:
#
#   docker build -f tools/netsim/Dockerfile -t hikyaku-netsim .
#   docker run --rm --privileged -v "$HOME/hikyaku-netsim-out:/tmp/netsim-out" hikyaku-netsim
#
# Options such as --profiles 620ms or --systems hikyaku,tuic go after the image name.
# For Hikyaku/direct only, build with --build-arg HIKYAKU_ONLY=1 to skip TUIC and satmux.
# To compare builds with the same transport (use --systems '' for variants only):
#
#   docker run --rm --privileged -v /path/to/linux-binaries:/opt/hk-b:ro hikyaku-netsim \
#     --quick --profiles geo-congested --systems direct \
#     --hikyaku-variant ws=/usr/local/bin:ws \
#     --hikyaku-variant lowmem-ws=/usr/local/hikyaku-lowmem:ws \
#     --hikyaku-variant other-ws=/opt/hk-b:ws
#
# The mounted directory must contain hikyaku-server and hikyaku-client. Build both
# from the other checkout with GOOS=linux GOARCH=arm64 CGO_ENABLED=0 on arm64.
# Mount an output directory as above to keep logs and results (results.md, results.json).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/ ./cmd/hikyaku-server ./cmd/hikyaku-client ./tools/netsim \
 && CGO_ENABLED=0 go build -tags with_low_memory -o /out-lowmem/ ./cmd/hikyaku-server ./cmd/hikyaku-client

FROM debian:trixie-slim
ARG TARGETARCH
# Changing either pin needs new sums in tools/netsim/checksums.sha256.
ARG SATMUX_COMMIT=2922ebb835d0eb939ddbdfa3b5e7e0f247a0dc0c
ARG TUIC_VERSION=v2.0.0-dev10
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl iproute2 openssl python3 \
 && rm -rf /var/lib/apt/lists/*
COPY tools/netsim/checksums.sha256 /tmp/dl/
ARG HIKYAKU_ONLY=0
RUN if [ "$HIKYAKU_ONLY" = 1 ]; then rm -r /tmp/dl && exit 0; fi \
 && arch=$([ "$TARGETARCH" = arm64 ] && echo aarch64 || echo x86_64) \
 && cd /tmp/dl \
 && for side in server client; do \
      curl -fsSLO https://github.com/Itsusinn/tuic/releases/download/$TUIC_VERSION/tuic-$side-$arch-linux-musl \
      || exit 1; \
    done \
 && curl -fsSLO https://raw.githubusercontent.com/Th0rgal/satmux/$SATMUX_COMMIT/satmux.py \
 && sha256sum --check --strict --ignore-missing checksums.sha256 \
 && install -m 755 tuic-server-$arch-linux-musl /usr/local/bin/tuic-server \
 && install -m 755 tuic-client-$arch-linux-musl /usr/local/bin/tuic-client \
 && install -D -m 644 satmux.py /opt/satmux/satmux.py \
 && cd / && rm -r /tmp/dl
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /out-lowmem/ /usr/local/hikyaku-lowmem/
COPY tools/netsim/compare/ /opt/compare/
ENTRYPOINT ["python3", "/opt/compare/compare.py"]
