FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gcc-13 g++-13 cmake git python3 curl ca-certificates \
    autoconf automake libtool pkg-config make bzip2 iproute2 libfmt-dev libssl-dev libgmp-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/FPSI
COPY . .
RUN chmod +x scripts/build.sh && ./scripts/build.sh
CMD ["bash"]
