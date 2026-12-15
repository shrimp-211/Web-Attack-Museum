FROM hp-dyn-ssh:1.0

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 kmod net-tools \
 && rm -rf /var/lib/apt/lists/*

# The guest kernel is the host's 6.8.0-63-generic; its e1000 driver is a
# module.  e1000 is a fully emulated PCI NIC and is far more reliable under
# TCG than virtio-net, so the microVM image carries this one module.
RUN mkdir -p /lib/modules/6.8.0-63-generic/kernel/drivers/net/ethernet/intel/e1000
COPY e1000.ko.zst /lib/modules/6.8.0-63-generic/kernel/drivers/net/ethernet/intel/e1000/e1000.ko.zst

COPY hp-init.sh /sbin/hp-init
RUN chmod 0755 /sbin/hp-init
