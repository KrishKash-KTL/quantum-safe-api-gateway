FROM golang:alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/gateway ./cmd/gateway && \
    CGO_ENABLED=0 GOOS=linux go build -o /out/backend ./cmd/backend && \
    CGO_ENABLED=0 GOOS=linux go build -o /out/client  ./cmd/client

FROM alpine:3.20
RUN adduser -D -u 10001 appuser
WORKDIR /app

COPY --from=builder /out/gateway /out/backend /out/client ./
RUN mkdir -p /app/benchmarks && chown -R appuser:appuser /app

USER appuser
EXPOSE 8080 9090
CMD ["./gateway"]