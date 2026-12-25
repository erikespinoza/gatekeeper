# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gatekeeper ./cmd/gatekeeper

FROM gcr.io/distroless/static-debian13:nonroot
USER 65532:65532
COPY --from=build /out/gatekeeper /gatekeeper

ENTRYPOINT ["/gatekeeper"]
CMD ["-config", "/etc/gatekeeper/config.yaml"]
