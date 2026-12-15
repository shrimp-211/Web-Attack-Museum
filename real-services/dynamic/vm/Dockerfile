FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends qemu-system-x86 \
 && rm -rf /var/lib/apt/lists/*

# The microVM disk, kernel and initrd are bind-mounted read-only at /vm.
ENTRYPOINT []
CMD ["/usr/bin/qemu-system-x86_64", "--version"]
