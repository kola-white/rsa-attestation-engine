FROM golang:1.26.12 AS build
ENV GOTOOLCHAIN=local
# Bound compilation pressure on the existing small production host. These
# variables belong only to the builder stage, not the deployed service.
ENV GOMAXPROCS=1 GOMEMLIMIT=64MiB GOFLAGS=-p=1
WORKDIR /src

ARG BUILD_SHA=development

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN test ! -e .env
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags "-X github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/buildinfo.GitSHA=${BUILD_SHA}" \
    -o /out/evt-api-go \
    ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/publish-portable ./cmd/publish-portable
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/mcp03-control ./cmd/mcp03-control
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/lifecycle-control ./cmd/lifecycle-control

FROM gcr.io/distroless/base-debian12
WORKDIR /
COPY --from=build /out/evt-api-go /evt-api-go
COPY --from=build /out/publish-portable /publish-portable
COPY --from=build /out/mcp03-control /mcp03-control
COPY --from=build /out/lifecycle-control /lifecycle-control
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/evt-api-go"]
