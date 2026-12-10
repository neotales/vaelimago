# Vaelimago Linux Builder Container
# Runs QEMU/KVM (with /dev/kvm passthrough when available), qemu-img,
# offline rootfs-to-VM disk assembly (e2fsprogs/dosfstools/parted), and OpenSSH.

FROM debian:bookworm-slim

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    qemu-system-x86 \
    qemu-system-arm \
    qemu-utils \
    ovmf \
    qemu-efi-aarch64 \
    swtpm \
    e2fsprogs \
    dosfstools \
    parted \
    openssh-client \
    ca-certificates \
    curl \
    tar \
    zstd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
ENTRYPOINT ["/bin/sh", "-ec"]
