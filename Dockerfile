FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/distrivault ./cmd/distrivault

FROM alpine:3.21
COPY --from=builder /out/distrivault /usr/local/bin/distrivault
ENTRYPOINT ["distrivault"]
