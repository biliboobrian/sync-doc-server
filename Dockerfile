# syntax=docker/dockerfile:1
# The build stage runs on the build machine's architecture and cross-compiles
# (fast multi-arch builds, no QEMU emulation of the Go compiler).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/syncdoc-server . \
 && mkdir -p /out/data

# Final image: a single static binary, no shell, no OS (~15 MB).
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/syncdoc-server /syncdoc-server
COPY --from=build --chown=1000:1000 /out/data /data
USER 1000:1000
ENV SYNCDOC_DATA=/data SYNCDOC_ADDR=:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["/syncdoc-server", "healthcheck"]
ENTRYPOINT ["/syncdoc-server"]
CMD ["serve"]
