FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/mmpanel ./cmd/mmpanel

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN useradd -r -u 65532 app 2>/dev/null || true
COPY --from=build /out/mmpanel /usr/local/bin/mmpanel
WORKDIR /app
EXPOSE 12889
ENTRYPOINT ["/usr/local/bin/mmpanel"]
