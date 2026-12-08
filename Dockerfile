FROM golang:1.22-alpine AS builder
WORKDIR /app
RUN apk add --no-cache gcc musl-dev
COPY . .
RUN go mod tidy
RUN CGO_ENABLED=1 GOOS=linux go build -o maps-barcode .

FROM alpine:latest
WORKDIR /app
RUN apk add --no-cache sqlite-libs ca-certificates
COPY --from=builder /app/maps-barcode .
COPY --from=builder /app/static ./static

EXPOSE 8080
CMD ["./maps-barcode"]
