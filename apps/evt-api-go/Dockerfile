FROM golang:1.26.11 AS build
ENV GOTOOLCHAIN=local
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

FROM gcr.io/distroless/base-debian12
WORKDIR /
COPY --from=build /out/evt-api-go /evt-api-go
COPY --from=build /out/publish-portable /publish-portable
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/evt-api-go"]
