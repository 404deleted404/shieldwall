FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="-s -w" -o /shieldwall ./cmd/shieldwall

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -H shieldwall && mkdir -p /var/lib/shieldwall && chown shieldwall /var/lib/shieldwall
COPY --from=build /shieldwall /usr/local/bin/shieldwall
USER shieldwall
EXPOSE 80 443
ENTRYPOINT ["/usr/local/bin/shieldwall", "-config", "/etc/shieldwall/shieldwall.json"]
