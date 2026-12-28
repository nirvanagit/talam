# Packages a prebuilt talam binary into a distroless image. The Go build
# happens on the host (`make build`, or the release workflow), not inside
# Docker: faster, and no module downloads in-container.
#
# BINARY selects talam-agent|talam-server|talam-operator|talam-mesh-mcp.
# TARGETARCH is set by `docker buildx --platform` (amd64, arm64) and picks
# bin/linux_<arch>/<binary>.
FROM gcr.io/distroless/static-debian12:nonroot
ARG BINARY
ARG TARGETARCH
COPY bin/linux_${TARGETARCH}/${BINARY} /talam
ENTRYPOINT ["/talam"]
