# Multistage Dockerfile for fully static, zero-dependency musl Linux build
FROM alpine:latest AS builder

# Install build dependencies
RUN apk add --no-cache \
    gcc \
    musl-dev \
    nasm \
    make \
    libpcap-dev \
    git

# Set working directory
WORKDIR /app

# Copy all source files
COPY Makefile parser.asm sniffer.h ./
COPY main.c capture.c monitor.c batch.c ai.c json.c http_client.c output.c server.c ./

# Compile fully static stripped binary
RUN make static

# Minimal scratch run environment for binary container extraction
FROM scratch
COPY --from=builder /app/sniffer /sniffer
ENTRYPOINT ["/sniffer"]
